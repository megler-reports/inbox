"""The plaintext: a ZIP of the scrubbed log files and report.json, the report itself, whose `files` lists them
(protocol-v1.md, "The ZIP")."""

from __future__ import annotations

import hashlib
import io
import re
import zipfile
from typing import Dict, List, Optional, Sequence, Tuple

from . import canonical, config
from .errors import Reject

REPORT = "report.json"
NAME = re.compile(r"(?:[A-Za-z0-9][A-Za-z0-9._-]{0,99}/)?[A-Za-z0-9][A-Za-z0-9._-]{0,99}\.(?:log|txt)")
FIXED_TIME = (1980, 1, 1, 0, 0, 0)
MAX_REPORT_JSON = 256 * 1024


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def read(plaintext: bytes, kind: str) -> Tuple[Dict[str, bytes], dict]:
    """(the log files, report.json parsed): every file listed in report.json's files with its size and SHA-256, and
    nothing else in the ZIP. Raises Reject("zip" | "report-json" | "manifest")."""
    try:
        z = zipfile.ZipFile(io.BytesIO(plaintext))
    except (zipfile.BadZipFile, ValueError, OSError) as e:
        raise Reject("zip", f"not a ZIP ({type(e).__name__})")
    with z:
        infos = [i for i in z.infolist() if not i.is_dir()]
        names = [i.filename for i in infos]
        if len(names) != len(set(names)):
            raise Reject("zip", "two entries of one name")
        limit = config.MAX_FILES_APP if kind == "app" else config.MAX_FILES_ALL
        if not 1 <= len(infos) <= limit + 1:
            raise Reject("zip", f"{len(infos)} entries")
        if sum(i.file_size for i in infos) > config.MAX_TOTAL:
            raise Reject("zip", "too big unpacked")
        files: Dict[str, bytes] = {}
        report_raw: Optional[bytes] = None
        for info in infos:
            if info.flag_bits & 0x1:
                raise Reject("zip", "an encrypted entry")
            if info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
                raise Reject("zip", "a compression method other than stored or deflate")
            if info.file_size > (MAX_REPORT_JSON if info.filename == REPORT else config.MAX_FILE):
                raise Reject("zip", "a file too big")
            name = info.filename
            if name != REPORT:
                if not NAME.fullmatch(name) or ".." in name:
                    raise Reject("zip", "a file name outside the allowed shape")
                if kind == "app" and "/" in name:
                    raise Reject("zip", "a folder in an app's report")
            try:
                with z.open(info) as f:
                    data = f.read(config.MAX_FILE + 1)
            except (zipfile.BadZipFile, ValueError, OSError, EOFError, NotImplementedError) as e:
                raise Reject("zip", f"an entry does not unpack ({type(e).__name__})")
            if len(data) != info.file_size:
                raise Reject("zip", "an entry's size is not what the ZIP says")
            if name == REPORT:
                report_raw = data
            else:
                files[name] = data
    if report_raw is None:
        raise Reject("report-json", "no report.json")
    try:
        report = canonical.loads_strict(report_raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise Reject("report-json", "report.json is not JSON")
    if not isinstance(report, dict):
        raise Reject("report-json", "report.json is not an object")
    check_files(report.get("files"), files)
    return files, report


def check_files(listed, files: Dict[str, bytes]) -> None:
    if not isinstance(listed, list) or not listed:
        raise Reject("manifest", "report.json's files is not a list of the files")
    seen = set()
    for e in listed:
        if not isinstance(e, dict) or set(e) != {"name", "size", "sha256"}:
            raise Reject("manifest", "an entry's keys")
        name = e["name"]
        if not isinstance(name, str) or name in seen or name not in files:
            raise Reject("manifest", "an entry not in the ZIP, or twice")
        seen.add(name)
        if e["size"] != len(files[name]) or e["sha256"] != _sha(files[name]):
            raise Reject("manifest", "an entry's size or sha256")
    if seen != set(files):
        raise Reject("manifest", "files in the ZIP report.json does not list")


def files_list(files: Sequence[Tuple[str, bytes]]) -> List[dict]:
    """report.json's files for these files, in their order."""
    return [{"name": n, "size": len(d), "sha256": _sha(d)} for n, d in files]


def build(files: Sequence[Tuple[str, bytes]], report: dict) -> bytes:
    """A ZIP as Megler makes it: the files in order, then report.json (canonical JSON); deflate; fixed times."""
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        for name, data in list(files) + [(REPORT, canonical.dumps(report))]:
            info = zipfile.ZipInfo(name, date_time=FIXED_TIME)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            z.writestr(info, data, compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)
    return out.getvalue()


def text_of(data: bytes) -> Tuple[str, int]:
    """(the file as text, how many bytes were not UTF-8)."""
    if data.startswith(b"\xef\xbb\xbf"):
        data = data[3:]
    text = data.decode("utf-8", errors="replace")
    bad = text.count("�") - data.decode("utf-8", errors="ignore").count("�")
    return text, bad
