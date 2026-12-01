"""The plaintext: a ZIP of the scrubbed log files and manifest.json (protocol-v1.md, "The ZIP")."""

from __future__ import annotations

import hashlib
import io
import json
import re
import zipfile
from typing import Dict, List, Optional, Sequence, Tuple

from . import canonical, config
from .errors import Reject

MANIFEST = "manifest.json"
NAME = re.compile(r"(?:[A-Za-z0-9][A-Za-z0-9._-]{0,99}/)?[A-Za-z0-9][A-Za-z0-9._-]{0,99}\.(?:log|txt)")
FIXED_TIME = (1980, 1, 1, 0, 0, 0)


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def read(plaintext: bytes, kind: str, report_id: str) -> Dict[str, bytes]:
    """The files of the ZIP (manifest.json checked and left out). Raises Reject("zip" | "manifest")."""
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
        manifest_raw: Optional[bytes] = None
        for info in infos:
            if info.flag_bits & 0x1:
                raise Reject("zip", "an encrypted entry")
            if info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
                raise Reject("zip", "a compression method other than stored or deflate")
            if info.file_size > config.MAX_FILE:
                raise Reject("zip", "a file too big")
            name = info.filename
            if name != MANIFEST:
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
            if name == MANIFEST:
                manifest_raw = data
            else:
                files[name] = data
    if manifest_raw is None:
        raise Reject("manifest", "no manifest.json")
    check_manifest(manifest_raw, files, report_id)
    return files


def check_manifest(raw: bytes, files: Dict[str, bytes], report_id: str) -> None:
    try:
        m = canonical.loads_strict(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise Reject("manifest", "not JSON")
    if not isinstance(m, dict) or set(m) != {"v", "report_id", "files"} or m["v"] != 1:
        raise Reject("manifest", "its keys")
    if m["report_id"] != report_id:
        raise Reject("manifest", "another report_id")
    listed = m["files"]
    if not isinstance(listed, list):
        raise Reject("manifest", "files is not a list")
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
        raise Reject("manifest", "files in the ZIP it does not list")


def manifest(files: Sequence[Tuple[str, bytes]], report_id: str) -> bytes:
    return canonical.dumps({"v": 1, "report_id": report_id,
                            "files": [{"name": n, "size": len(d), "sha256": _sha(d)} for n, d in files]})


def build(files: Sequence[Tuple[str, bytes]], report_id: str) -> bytes:
    """A ZIP as Megler makes it: the files in order, then manifest.json; deflate; fixed times (reproducible)."""
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        for name, data in list(files) + [(MANIFEST, manifest(files, report_id))]:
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
