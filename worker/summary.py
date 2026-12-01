"""The report issue's shape (protocol-v1.md): its title, its body (the public header), its part comments, and the
report itself (report.json in the encrypted ZIP)."""

from __future__ import annotations

import base64
import binascii
import datetime as dt
import re
from typing import Dict, List, Optional, Sequence, Tuple

from . import canonical, config
from .errors import Reject

TITLE = re.compile(r"report v1 ([0-9a-f]{32})")
BODY = re.compile(r"```json[ \t]*\r?\n(.*)\r?\n```", re.DOTALL)
PART_HEAD = re.compile(r"part ([1-9][0-9]{0,2})/([1-9][0-9]{0,2})[ \t]*\r?\n")
B64 = re.compile(r"[A-Za-z0-9+/]*={0,2}")
HEX32 = re.compile(r"[0-9a-f]{32}")
HEX64 = re.compile(r"[0-9a-f]{64}")
CREATED = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")
VERSION = re.compile(r"[0-9]{1,5}\.[0-9]{1,5}\.[0-9]{1,5}\.[0-9]{1,6}")
OS_VERSION = re.compile(r"10\.0\.[0-9]{5}\.[0-9]{1,6}")
PACKAGE = re.compile(r"[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z0-9_]+)+")
FLAG = re.compile(r"[a-z0-9][a-z0-9._=:+-]*")
BUILD = re.compile(r"[A-Za-z0-9._+-]{0,64}")
ARCHES = ("ARM", "ARM64", "x64", "x86")
TIERS = ("T1", "T2", "T3", "T4", "A64")
STATUSES = ("works", "caveats", "partial", "broken", "external")
GRAPHICS = ("ANGLE", "Mesa")
KEY_KINDS = ("hello-attested", "tpm", "system-id", "none")

# The public header in the issue's body: what routes a report; nothing about the person, the phone or the apps.
HEADER_KEYS = {"v", "report_id", "kind", "created", "megler", "log"}
# The report itself: report.json inside the encrypted ZIP.
REPORT_KEYS = {"v", "report_id", "kind", "created", "megler", "os", "device", "tier", "app", "graphics", "flags",
               "status", "comment", "files", "device_key", "sig"}
REPORT_REQUIRED = REPORT_KEYS - {"graphics", "flags", "comment", "sig"}


def parse_title(title: str) -> str:
    m = TITLE.fullmatch(title or "")
    if not m:
        raise Reject("title", "not 'report v1 <32 hex>'")
    return m.group(1)


def parse_body(body: str) -> dict:
    """The public header from the issue's body."""
    if body is None or len(body) > config.MAX_BODY_CHARS:
        raise Reject("body", "missing or too long")
    m = BODY.fullmatch(body.strip())
    if not m:
        raise Reject("body", "not one ```json block")
    try:
        header = canonical.loads_strict(m.group(1))
    except (ValueError, RecursionError) as e:
        raise Reject("json", type(e).__name__)
    if not isinstance(header, dict):
        raise Reject("json", "not an object")
    return header


def _text(value, field: str, max_len: int, *, empty: bool = False, null: bool = False) -> None:
    if value is None and null:
        return
    if not isinstance(value, str):
        raise Reject("schema", f"{field}: not a string")
    if (not value and not empty) or len(value) > max_len:
        raise Reject("schema", f"{field}: length {len(value)}")
    allowed = "\n\r\t" if field == "comment" else ""
    if any((ord(c) < 0x20 and c not in allowed) or ord(c) == 0x7F or 0xD800 <= ord(c) <= 0xDFFF for c in value):
        raise Reject("schema", f"{field}: control characters")


def _int(value, field: str, lo: int, hi: int, *, null: bool = False) -> None:
    if value is None and null:
        return
    if not isinstance(value, int) or isinstance(value, bool) or not lo <= value <= hi:
        raise Reject("schema", f"{field}: not an integer in {lo}..{hi}")


def _obj(value, field: str, keys: set, required: set) -> dict:
    if not isinstance(value, dict):
        raise Reject("schema", f"{field}: not an object")
    extra = set(value) - keys
    missing = required - set(value)
    if extra or missing:
        raise Reject("schema", f"{field}: keys extra {sorted(extra)} missing {sorted(missing)}")
    return value


def parse_created(created: str) -> dt.datetime:
    return dt.datetime.strptime(created, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=dt.timezone.utc)


def _common(s: dict, what: str) -> None:
    """v, report_id, kind and created: the shapes the header and the report share."""
    if s["v"] != config.PROTOCOL_VERSION or isinstance(s["v"], bool):
        raise Reject("schema", f"{what}: v")
    if not isinstance(s["report_id"], str) or not HEX32.fullmatch(s["report_id"]):
        raise Reject("schema", f"{what}: report_id")
    if s["kind"] not in ("app", "all"):
        raise Reject("schema", f"{what}: kind")
    if not isinstance(s["created"], str) or not CREATED.fullmatch(s["created"]):
        raise Reject("schema", f"{what}: created")
    try:
        parse_created(s["created"])
    except ValueError:
        raise Reject("schema", f"{what}: created")


def check_header(h: dict, report_id: str, issue_created: Optional[dt.datetime] = None) -> None:
    """The public header: exactly v, report_id, kind, created, megler {version, arch}, log {enc, parts, ct_sha256},
    every value of a fixed shape, so that the public issue can hold no free text."""
    if set(h) != HEADER_KEYS:
        raise Reject("schema", f"header: keys extra {sorted(set(h) - HEADER_KEYS)} missing {sorted(HEADER_KEYS - set(h))}")
    _common(h, "header")
    if h["report_id"] != report_id:
        raise Reject("report-id", "the header's report_id is not the title's")
    created = parse_created(h["created"])
    if issue_created is not None:
        if created > issue_created + dt.timedelta(seconds=config.CREATED_FUTURE_S) or \
                created < issue_created - dt.timedelta(seconds=config.CREATED_PAST_S):
            raise Reject("created", "too far from the issue's time")
    m = _obj(h["megler"], "header.megler", {"version", "arch"}, {"version", "arch"})
    if not isinstance(m["version"], str) or not VERSION.fullmatch(m["version"]):
        raise Reject("schema", "header.megler.version")
    if m["arch"] not in ARCHES:
        raise Reject("schema", "header.megler.arch")
    lg = _obj(h["log"], "header.log", {"enc", "parts", "ct_sha256"}, {"enc", "parts", "ct_sha256"})
    if lg["enc"] != config.ENC:
        raise Reject("schema", "header.log.enc")
    _int(lg["parts"], "header.log.parts", 1, config.MAX_PARTS)
    if not isinstance(lg["ct_sha256"], str) or not HEX64.fullmatch(lg["ct_sha256"]):
        raise Reject("schema", "header.log.ct_sha256")


def check_report(s: dict, header: dict) -> None:
    """report.json, member by member, and equal to the header in the members they share. Raises
    Reject("schema" | "header-mismatch"). (Its files list is held against the ZIP by archive.read.)"""
    if not isinstance(s, dict):
        raise Reject("schema", "report.json is not an object")
    extra = set(s) - REPORT_KEYS
    missing = REPORT_REQUIRED - set(s)
    if extra or missing:
        raise Reject("schema", f"report: keys extra {sorted(extra)} missing {sorted(missing)}")
    _common(s, "report")

    m = _obj(s["megler"], "megler", {"version", "arch", "build"}, {"version", "arch"})
    if not isinstance(m["version"], str) or not VERSION.fullmatch(m["version"]):
        raise Reject("schema", "megler.version")
    if m["arch"] not in ARCHES:
        raise Reject("schema", "megler.arch")
    if "build" in m and (not isinstance(m["build"], str) or not BUILD.fullmatch(m["build"])):
        raise Reject("schema", "megler.build")
    if (s["report_id"], s["kind"], s["created"], m["version"], m["arch"]) != \
            (header["report_id"], header["kind"], header["created"], header["megler"]["version"],
             header["megler"]["arch"]):
        raise Reject("header-mismatch", "report.json is not what the public header says")

    o = _obj(s["os"], "os", {"name", "version", "arch"}, {"name", "version", "arch"})
    _text(o["name"], "os.name", 40)
    if not isinstance(o["version"], str) or not OS_VERSION.fullmatch(o["version"]):
        raise Reject("schema", "os.version")
    if o["arch"] not in ARCHES:
        raise Reject("schema", "os.arch")

    d = _obj(s["device"], "device", {"manufacturer", "model", "ram_mb", "soc", "gpu"}, {"manufacturer", "model", "ram_mb"})
    _text(d["manufacturer"], "device.manufacturer", 100, empty=True, null=True)
    _text(d["model"], "device.model", 120)
    _int(d["ram_mb"], "device.ram_mb", 128, 1 << 20)
    _text(d.get("soc"), "device.soc", 100, null=True)
    _text(d.get("gpu"), "device.gpu", 100, null=True)

    if s["tier"] not in TIERS:
        raise Reject("schema", "tier")

    if s["kind"] == "app":
        a = _obj(s["app"], "app", {"package", "name", "version_name", "version_code"}, {"package"})
        if not isinstance(a["package"], str) or len(a["package"]) > 200 or not PACKAGE.fullmatch(a["package"]):
            raise Reject("schema", "app.package")
        _text(a.get("name"), "app.name", 100, null=True)
        _text(a.get("version_name"), "app.version_name", 100, null=True)
        _int(a.get("version_code"), "app.version_code", 0, 2 ** 53 - 1, null=True)
    else:
        a = s["app"]
        if not isinstance(a, list) or not 1 <= len(a) <= config.MAX_ALL_PACKAGES or len(set(map(str, a))) != len(a):
            raise Reject("schema", "app: not a list of 1..64 different packages")
        for p in a:
            if not isinstance(p, str) or len(p) > 200 or not PACKAGE.fullmatch(p):
                raise Reject("schema", "app[]: not a package name")

    if s.get("graphics") is not None and s["graphics"] not in GRAPHICS:
        raise Reject("schema", "graphics")
    flags = s.get("flags", [])
    if not isinstance(flags, list) or len(flags) > 32 or len(set(map(str, flags))) != len(flags):
        raise Reject("schema", "flags")
    for f in flags:
        if not isinstance(f, str) or len(f) > 80 or not FLAG.fullmatch(f):
            raise Reject("schema", "flags[]")
    # A report of all logs carries no judgement of its own (one status for every app in it would say nothing): Megler
    # sends "none" there; a status chosen by a Megler from before that is taken and not used.
    if s["status"] not in STATUSES and not (s["status"] == "none" and s["kind"] == "all"):
        raise Reject("schema", "status")
    if s.get("comment") is not None:
        _text(s["comment"], "comment", config.COMMENT_MAX, empty=True)

    if not isinstance(s["files"], list) or not s["files"]:
        raise Reject("schema", "files")
    for e in s["files"]:
        if not isinstance(e, dict) or set(e) != {"name", "size", "sha256"} or not isinstance(e["name"], str) or \
                not isinstance(e["sha256"], str) or not HEX64.fullmatch(e["sha256"]):
            raise Reject("schema", "files[]")
        _int(e["size"], "files[].size", 0, config.MAX_FILE)

    k = _obj(s["device_key"], "device_key", {"kind", "pub", "attestation", "id_hash"}, {"kind"})
    if k["kind"] not in KEY_KINDS:
        raise Reject("schema", "device_key.kind")
    for f in ("pub", "attestation"):
        if f in k and (not isinstance(k[f], str) or not k[f] or len(k[f]) > 20000 or not B64.fullmatch(k[f])):
            raise Reject("schema", f"device_key.{f}")
    if "id_hash" in k and (not isinstance(k["id_hash"], str) or not HEX64.fullmatch(k["id_hash"])):
        raise Reject("schema", "device_key.id_hash")
    kind = k["kind"]
    if kind in ("hello-attested", "tpm") and "pub" not in k:
        raise Reject("schema", f"device_key: {kind} without pub")
    # hello-attested without attestation is allowed: Windows gave none (TPM 1.2, no AIK yet); it is quarantined.
    if kind == "system-id" and "id_hash" not in k:
        raise Reject("schema", "device_key: system-id without id_hash")
    if kind != "system-id" and "id_hash" in k:
        raise Reject("schema", "device_key: id_hash only with system-id")
    if kind == "none" and set(k) != {"kind"}:
        raise Reject("schema", "device_key: none with more")
    if kind in ("system-id", "none") and "attestation" in k:
        raise Reject("schema", "device_key: attestation without a TPM key")
    if "pub" in k:
        if not isinstance(s.get("sig"), str) or not s["sig"] or len(s["sig"]) > 2000 or not B64.fullmatch(s["sig"]):
            raise Reject("schema", "sig missing or not base64")
    elif "sig" in s:
        raise Reject("schema", "sig without a key")
    try:
        canonical.dumps(s)
    except ValueError as e:
        raise Reject("schema", str(e))


def header_of(report: dict, ct_sha256: str, parts: int) -> dict:
    """The public header for a report (what Megler posts as the issue's body)."""
    return {"v": report["v"], "report_id": report["report_id"], "kind": report["kind"], "created": report["created"],
            "megler": {"version": report["megler"]["version"], "arch": report["megler"]["arch"]},
            "log": {"enc": config.ENC, "parts": parts, "ct_sha256": ct_sha256}}


# --- the parts ---

def parse_part(body: str) -> Optional[Tuple[int, int, bytes]]:
    """(i, N, slice) of a 'part i/N' comment, None for anything else."""
    if body is None or len(body) > config.MAX_COMMENT_CHARS:
        return None
    m = PART_HEAD.match(body)
    if not m:
        return None
    text = "".join(body[m.end():].split())
    if not B64.fullmatch(text) or len(text) % 4:
        raise Reject("parts-format", "a part is not base64")
    try:
        data = base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError):
        raise Reject("parts-format", "a part is not base64")
    return int(m.group(1)), int(m.group(2)), data


def assemble(comments: Sequence[Tuple[str, str]], parts: int) -> Optional[bytes]:
    """The blob from the bot's comments [(author, body)], None while parts are missing. Comments by others are left out."""
    got: Dict[int, bytes] = {}
    for author, body in comments:
        if author != config.BOT_LOGIN:
            continue
        p = parse_part(body)
        if p is None:
            continue
        i, n, data = p
        if n != parts or not 1 <= i <= n:
            raise Reject("parts-format", f"part {i}/{n} for {parts} parts")
        if i in got and got[i] != data:
            raise Reject("parts-conflict", f"two different part {i}")
        got[i] = data
    if len(got) < parts:
        return None
    for i in range(1, parts):
        if len(got[i]) != config.SLICE_BYTES:
            raise Reject("parts-format", f"part {i} is {len(got[i])} bytes, not {config.SLICE_BYTES}")
    if not 1 <= len(got[parts]) <= config.SLICE_BYTES:
        raise Reject("parts-format", "the last part's size")
    return b"".join(got[i] for i in range(1, parts + 1))


def split_blob(blob: bytes) -> List[str]:
    """The part comments' bodies for a blob (what Megler posts)."""
    slices = [blob[i:i + config.SLICE_BYTES] for i in range(0, len(blob), config.SLICE_BYTES)]
    n = len(slices)
    return [f"part {i}/{n}\n" + base64.b64encode(s).decode("ascii") for i, s in enumerate(slices, 1)]


def issue_body(header: dict) -> str:
    """The issue's body for a header (what Megler posts): the canonical JSON in one ```json block."""
    return "```json\n" + canonical.dumps(header).decode("utf-8") + "\n```"
