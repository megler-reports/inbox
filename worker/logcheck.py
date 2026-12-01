"""Is this Megler's log, and the log of what the summary says? (protocol-v1.md, "What the worker checks in the log")

Hard failures raise Reject; soft ones are notes in the verdict (and keep an unverified string off the public page)."""

from __future__ import annotations

import posixpath
import re
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Tuple

from . import archive, config
from .errors import Reject

TS = r"([0-9]{2}):([0-9]{2}):([0-9]{2})\.([0-9]{3}) [A-Z] "
TS_LINE = re.compile(TS)
HEADER = re.compile(TS + r"shell: Megler for Windows 10 Mobile ([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+) "
                         r"\((ARM|ARM64|x64|x86), ([A-Za-z.]+) ([0-9.]+)\)(?:, its package ([0-9.]+))?\r?$")
DEVICE = re.compile(TS + r"shell: phone: (.+), ([0-9.]+) (bytes|KB|MB|GB|TB) of memory, "
                         r"[0-9.]+ (?:bytes|KB|MB|GB|TB) of it free\r?$")
SHOWING = re.compile(TS + r"shell: ui: showing (.+?)\r?$")
GRAPHICS = re.compile(TS + r"shell: session: graphics: (ANGLE|Mesa)")
FLAGS = re.compile(TS + r"shell: diag: flags from [^:]*: (.+?)\r?$")
MAIN_LOG = re.compile(r"megler(?:\.prev[0-9]*)?\.log")
SLEEP = re.compile(r"shell: app: (?:suspending|resuming|launched|leaving the background|Windows gives [0-9]+ ms to suspend)")
OFFSET = re.compile(r"(?<![A-Za-z0-9_.+-])([A-Za-z0-9_+-][A-Za-z0-9_.+-]*\.(?:so|exe|dll))\+0x([0-9a-fA-F]{1,10})\b")
CODE_CONTEXT = re.compile(r"(?:\bin |\bcalled from |\bpc |\blr |\bat [0-9a-fA-F]{1,16} \()$")
UNIT = {"bytes": 1 / 1048576, "KB": 1 / 1024, "MB": 1, "GB": 1024, "TB": 1024 * 1024}
HEADER_WITHIN = 20
DEVICE_WITHIN = 400

# (version, arch, module, offset, code?) -> True inside, False outside, None: no index for it
MapCheck = Callable[[str, str, str, int, bool], Optional[bool]]


@dataclass
class Findings:
    notes: List[str] = field(default_factory=list)
    unverified: set = field(default_factory=set)      # summary fields not seen in the log: kept off the public page
    offsets_checked: int = 0
    maps_missing: set = field(default_factory=set)


@dataclass
class Header:
    version: str
    arch: str
    family: str
    os_version: str


def _secs(m: "re.Match[str]") -> int:
    h, mi, s = int(m.group(1)), int(m.group(2)), int(m.group(3))
    if h > 23 or mi > 59 or s > 59:
        raise Reject("timestamps", "a time that is no time of day")
    return h * 3600 + mi * 60 + s


def check_timestamps(name: str, text: str) -> None:
    lines = [l for l in text.split("\n") if l.strip()]
    if not lines:
        raise Reject("log-header", f"{name} is empty")
    if not TS_LINE.match(lines[0]):
        raise Reject("timestamps", f"{name}: the first line has no time")
    stamped = 0
    wraps = 0
    prev = None
    prev_line = ""
    for line in lines:
        m = TS_LINE.match(line)
        if not m:
            continue
        stamped += 1
        t = _secs(m) * 1000 + int(m.group(4))
        if prev is not None and t < prev - config.TIME_BACKWARDS_S * 1000:
            # The clock may only go back where a day has passed: past midnight while running, or while the app was
            # suspended (the line before says it went, or this one that it came back).
            running = prev >= config.MIDNIGHT_FROM_S * 1000 and t <= config.MIDNIGHT_TO_S * 1000
            asleep = SLEEP.search(prev_line) is not None or SLEEP.search(line) is not None
            wraps += 1
            if not (running or asleep) or wraps > config.MAX_DAY_WRAPS:
                raise Reject("timestamps", f"{name}: the time goes back")
        prev = t
        prev_line = line
    if stamped < config.MIN_LOG_LINES or stamped < config.MIN_TIMESTAMPED_SHARE * len(lines):
        raise Reject("timestamps", f"{name}: {stamped} of {len(lines)} lines have a time")


def header_of(name: str, text: str) -> Header:
    for line in text.split("\n", HEADER_WITHIN)[:HEADER_WITHIN]:
        m = HEADER.match(line)
        if m:
            return Header(m.group(5), m.group(6), m.group(7), m.group(8))
    raise Reject("log-header", f"{name}: no Megler header line")


def check_device(text: str, summary: dict, f: Findings) -> None:
    d = summary["device"]
    for line in text.split("\n", DEVICE_WITHIN)[:DEVICE_WITHIN]:
        m = DEVICE.match(line)
        if not m:
            continue
        said = m.group(5)
        want = ((d.get("manufacturer") or "") + " " + d["model"]).strip()
        if not (said == want or said.startswith(want + " (")):
            raise Reject("device", "the log's phone is not the summary's device")
        mb = float(m.group(6)) * UNIT[m.group(7)]
        if abs(mb - d["ram_mb"]) > max(config.RAM_TOLERANCE_MB, config.RAM_TOLERANCE * mb):
            raise Reject("device", "the log's memory is not the summary's ram_mb")
        return
    raise Reject("device", "no device line")


def _has_app(text: str, package: str) -> bool:
    p = re.escape(package)
    return re.search(r"shell: (?:app package: opening " + p + r"\r?$|app package: this is " + p + r"'s own package|"
                     r"session: starting \S+ \(" + p + r"[,)])", text, re.MULTILINE) is not None


def _name_seen(texts: List[str], name: str) -> bool:
    for text in texts:
        for m in SHOWING.finditer(text):
            if m.group(5) == name:
                return True
        if re.search(r"^the app: [A-Za-z0-9_.]+, " + re.escape(name) + r"\r?$", text, re.MULTILINE):
            return True
    return False


def check_offsets(name: str, text: str, version: Optional[str], arch: str, maps: Optional[MapCheck], f: Findings) -> None:
    """Megler's own offsets against the release's map index: a pc or return address the log names as one ("in",
    "called from", "pc", "lr", "at <address> (") inside the module's code, any other (a stack scan's) inside its image."""
    if version is None or maps is None:
        return
    for m in OFFSET.finditer(text):
        module, off = m.group(1), int(m.group(2), 16)
        if module.lower() not in ("megler.exe", "megler-core.so"):
            continue
        code = CODE_CONTEXT.search(text, max(0, m.start() - 24), m.start()) is not None
        inside = maps(version, arch.lower(), module, off, code)
        if inside is None:
            f.maps_missing.add(f"{version}/{arch.lower()}/{module}")
            continue
        f.offsets_checked += 1
        if not inside:
            raise Reject("crash-offset", f"{name}: a {module} offset outside its {'code' if code else 'image'} in {version}")


def check(files: Dict[str, bytes], summary: dict, maps: Optional[MapCheck] = None) -> Findings:
    f = Findings()
    texts: Dict[str, str] = {}
    for name, data in files.items():
        text, bad = archive.text_of(data)
        if bad > max(16, len(data) // 100):
            raise Reject("not-text", f"{name}: {bad} bytes that are not UTF-8")
        texts[name] = text

    m, o = summary["megler"], summary["os"]
    main_logs = {n: t for n, t in texts.items() if MAIN_LOG.fullmatch(posixpath.basename(n))}
    headers: Dict[str, Header] = {}
    for name, text in sorted(main_logs.items()):
        check_timestamps(name, text)
        headers[name] = header_of(name, text)

    if summary["kind"] == "app":
        if "megler.log" not in texts:
            raise Reject("log-header", "no megler.log")
        main = "megler.log"
    else:
        candidates = [n for n in ("Megler/megler.log",) if n in texts] or \
                     [n for n in sorted(main_logs) if posixpath.basename(n) == "megler.log"]
        if not candidates:
            raise Reject("log-header", "no megler.log in any folder")
        main = candidates[0]
    h = headers[main]
    if h.family not in config.ACCEPTED_FAMILIES:
        raise Reject("family", f"{h.family} is not taken yet")
    if (h.version, h.arch, h.family, h.os_version) != (m["version"], m["arch"], o["name"], o["version"]):
        raise Reject("version", "the log's Megler, architecture or Windows is not the summary's")
    check_device(texts[main], summary, f)

    if summary["kind"] == "app":
        package = summary["app"]["package"]
        if not _has_app(texts["megler.log"], package):
            raise Reject("app-lines", "the app's package is not opened in megler.log")
        name = summary["app"].get("name")
        if name and not _name_seen(list(texts.values()), name):
            f.notes.append("the app's name is not in the log: not published")
            f.unverified.add("app.name")
    else:
        for package in summary["app"]:
            folder_hit = any(n.startswith("MeglerApp." + package + ".") for n in texts)
            if not folder_hit and not any(_has_app(t, package) for t in texts.values()):
                raise Reject("app-lines", "a listed package has no logs in the ZIP")

    alltext = "\n".join(texts.values())
    gpu = summary["device"].get("gpu")
    if gpu and gpu not in alltext:
        f.notes.append("the GPU's name is not in the log: not published")
        f.unverified.add("device.gpu")
    if summary["device"].get("soc"):
        f.unverified.add("device.soc")  # Megler does not log the SoC: it is the summary's word, said so
    g = GRAPHICS.search(texts[main])
    if summary.get("graphics") and g and g.group(5) != summary["graphics"]:
        f.notes.append(f"the log's graphics is {g.group(5)}, the summary's {summary['graphics']}")
        f.unverified.add("graphics")
    said_flags = set()
    for fm in FLAGS.finditer(texts[main]):
        said_flags.update(x.strip() for x in fm.group(5).split(","))
    for flag in summary.get("flags", []):
        if flag not in said_flags:
            f.notes.append("a flag the log does not name")
            f.unverified.add("flags")
            break

    for name, text in sorted(texts.items()):
        hd = headers.get(name)
        check_offsets(name, text, hd.version if hd else None, hd.arch if hd else m["arch"], maps, f)
    return f
