"""The per-release map index kept in megler-reports/logs under maps/ (protocol-v1.md, "Map index").

    maps/<version>/<arch>.json      e.g. maps/0.1.0.844/arm.json   (arch as the log's header says it, lower case)

    {
      "format": "megler-map-index", "version": 1,
      "megler": "0.1.0.844", "arch": "arm",
      "modules": {
        "Megler.exe":     {"from": "Megler_0.1.0.844.map", "stamp": "6b0dd523", "base": "0x400000",
                           "image_end": "0x...", "code": [["0x1000", "0x4f93b8"], ...]},
        "megler-core.so": {"from": "megler-core.so (ELF)", "image_end": "0x...", "code": [[...], ...]}
      }
    }

Offsets in a log (Megler.exe+0x1dbe) are from the module's base, so for a PE they are RVAs and for an ELF virtual
addresses from the lowest PT_LOAD. "code" ranges are [start, end) of the executable sections; "image_end" is where the
image ends (a stack scan names any address in the image, data too, as module+offset). tools/make-map-index.py
makes the file from build/maps/Megler_<version>.map (MSVC's linker map) and, for builds that have it, megler-core.so.
"""

from __future__ import annotations

import json
import re
import struct
from typing import Dict, List, Optional, Tuple

FORMAT = "megler-map-index"

SEGMENTS = re.compile(r"^ ([0-9a-fA-F]{4}):([0-9a-fA-F]{8}) ([0-9a-fA-F]{8})H (\S+)\s+(CODE|DATA)\s*$")
PUBLIC = re.compile(r"^ ([0-9a-fA-F]{4}):([0-9a-fA-F]{8})\s+\S+\s+([0-9a-fA-F]{8}|[0-9a-fA-F]{16})\b")
BASE = re.compile(r"Preferred load address is ([0-9a-fA-F]+)")
STAMP = re.compile(r"Timestamp is ([0-9a-fA-F]+)")


def _hex(v: int) -> str:
    return hex(v)


def _merge(ranges: List[Tuple[int, int]]) -> List[Tuple[int, int]]:
    out: List[Tuple[int, int]] = []
    for lo, hi in sorted(ranges):
        if out and lo <= out[-1][1]:
            out[-1] = (out[-1][0], max(out[-1][1], hi))
        else:
            out.append((lo, hi))
    return out


def from_msvc_map(text: str, name: str) -> dict:
    """Megler.exe's code ranges from MSVC's linker map: the CODE pieces of each section, the section's RVA worked out
    from a public symbol in it (Rva+Base - base - offset)."""
    base_m = BASE.search(text)
    if not base_m:
        raise ValueError("no preferred load address: not an MSVC map")
    base = int(base_m.group(1), 16)
    pieces: Dict[int, List[Tuple[int, int, str]]] = {}
    section_rva: Dict[int, int] = {}
    in_publics = False
    for line in text.splitlines():
        if "Publics by Value" in line:
            in_publics = True
            continue
        if not in_publics:
            m = SEGMENTS.match(line)
            if m:
                sec, start, length, cls = int(m.group(1), 16), int(m.group(2), 16), int(m.group(3), 16), m.group(5)
                pieces.setdefault(sec, []).append((start, start + length, cls))
            continue
        m = PUBLIC.match(line)
        if m:
            sec, off, va = int(m.group(1), 16), int(m.group(2), 16), int(m.group(3), 16)
            if sec and sec not in section_rva and va >= base:
                section_rva[sec] = va - base - off
    code: List[Tuple[int, int]] = []
    end = 0
    unplaced = 0
    for sec, ps in pieces.items():
        size = max(hi for _, hi, _ in ps)
        if sec not in section_rva:
            unplaced += (size + 0xFFF) & ~0xFFF   # a section no public names (.pdata, .rsrc): it follows the others
            continue
        rva = section_rva[sec]
        end = max(end, rva + size)
        code += [(rva + lo, rva + hi) for lo, hi, cls in ps if cls == "CODE" and hi > lo]
    end = ((end + 0xFFF) & ~0xFFF) + unplaced
    if not code:
        raise ValueError("no code sections found")
    stamp = STAMP.search(text)
    return {"from": name, "stamp": stamp.group(1) if stamp else None, "base": _hex(base), "image_end": _hex(end),
            "code": [[_hex(lo), _hex(hi)] for lo, hi in _merge(code)]}


def from_elf(data: bytes, name: str) -> dict:
    """An ELF's executable sections (SHF_EXECINSTR), as offsets from its lowest PT_LOAD's address."""
    if data[:4] != b"\x7fELF":
        raise ValueError("not an ELF")
    cls, endian = data[4], data[5]
    e = "<" if endian == 1 else ">"
    if cls == 1:
        phoff, shoff = struct.unpack_from(e + "II", data, 0x1C)
        phentsize, phnum, shentsize, shnum = struct.unpack_from(e + "HHHH", data, 0x2A)
    elif cls == 2:
        phoff, shoff = struct.unpack_from(e + "QQ", data, 0x20)
        phentsize, phnum, shentsize, shnum = struct.unpack_from(e + "HHHH", data, 0x36)
    else:
        raise ValueError("an ELF class neither 32 nor 64")
    loads = []
    for i in range(phnum):
        o = phoff + i * phentsize
        if cls == 1:
            p_type, _, p_vaddr, _, _, p_memsz = struct.unpack_from(e + "IIIIII", data, o)
        else:
            p_type, _, _, p_vaddr, _, _, p_memsz = struct.unpack_from(e + "IIQQQQQ", data, o)
        if p_type == 1:
            loads.append((p_vaddr, p_vaddr + p_memsz))
    if not loads:
        raise ValueError("no PT_LOAD")
    low = min(lo for lo, _ in loads)
    end = max(hi for _, hi in loads) - low
    code = []
    for i in range(shnum):
        o = shoff + i * shentsize
        if cls == 1:
            _, sh_type, flags, addr, _, size = struct.unpack_from(e + "IIIIII", data, o)
        else:
            _, sh_type, flags, addr, _, size = struct.unpack_from(e + "IIQQQQ", data, o)
        if flags & 0x4 and sh_type != 8 and size:  # SHF_EXECINSTR, not NOBITS
            code.append((addr - low, addr - low + size))
    if not code:
        raise ValueError("no executable sections")
    return {"from": name, "image_end": _hex(end), "code": [[_hex(lo), _hex(hi)] for lo, hi in _merge(code)]}


def index(megler: str, arch: str, modules: Dict[str, dict]) -> dict:
    return {"format": FORMAT, "version": 1, "megler": megler, "arch": arch.lower(), "modules": modules}


def path_of(megler: str, arch: str) -> str:
    return f"maps/{megler}/{arch.lower()}.json"


class Index:
    def __init__(self, doc: dict):
        if doc.get("format") != FORMAT or doc.get("version") != 1:
            raise ValueError("not a megler-map-index")
        self.megler = doc["megler"]
        self.arch = doc["arch"]
        self.code: Dict[str, List[Tuple[int, int]]] = {
            name.lower(): [(int(lo, 16), int(hi, 16)) for lo, hi in m["code"]] for name, m in doc["modules"].items()}
        self.end: Dict[str, int] = {name.lower(): int(m["image_end"], 16) for name, m in doc["modules"].items()}

    @classmethod
    def loads(cls, text: str) -> "Index":
        return cls(json.loads(text))

    def inside(self, module: str, offset: int, code: bool) -> Optional[bool]:
        """Is `offset` in the module's code (code=True: a pc or a return address the log names as such) or anywhere
        in its image (a value a stack scan found)? None when the index does not have the module."""
        ranges = self.code.get(module.lower())
        if ranges is None:
            return None
        if code:
            return any(lo <= offset < hi for lo, hi in ranges)
        return 0 <= offset < self.end[module.lower()]
