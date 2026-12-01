#!/usr/bin/env python3
"""Makes a release's map index for the logs repo (worker/maps.py says the format).

    python tools/make-map-index.py --map <husk-w10m>/build/maps/Megler_0.1.0.844.map [--arch arm]
                                   [--core <package>/megler-core.so] [--out maps]

writes <out>/<version>/<arch>.json (default ./maps/0.1.0.844/arm.json). The version comes from the map's file name, the
architecture from the Megler_<version>.txt build-appx writes beside it (arch=...), unless given. --core adds
megler-core.so (the ARM64 and desktop builds load it beside Megler.exe).

Then, in a clone of megler-reports/logs:  copy the file to maps/<version>/<arch>.json, commit, push. The worker reads it
from there for every report of that release.

Mind: tools/build-appx.sh keeps one build/maps/Megler_<version>.map per version, so a release built for several
architectures leaves the last one's only. Make the index right after each architecture's build (or keep the maps per
architecture).
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from worker import maps  # noqa: E402

ARCHES = {"arm": "arm", "arm64": "arm64", "x64": "x64", "x86": "x86", "rt_arm": "arm", "xbox_x64": "x64"}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--map", required=True)
    ap.add_argument("--version")
    ap.add_argument("--arch")
    ap.add_argument("--core")
    ap.add_argument("--out", default="maps")
    args = ap.parse_args()

    name = os.path.basename(args.map)
    version = args.version or (re.fullmatch(r"Megler_([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)\.map", name) or [None, None])[1]
    if not version:
        sys.exit("give --version: the map's name is not Megler_<version>.map")
    arch = args.arch
    if not arch:
        txt = os.path.splitext(args.map)[0] + ".txt"
        m = re.search(r"\barch=(\S+)", open(txt, encoding="utf-8").read()) if os.path.exists(txt) else None
        if not m:
            sys.exit("give --arch: no Megler_<version>.txt with arch= beside the map")
        arch = m.group(1)
    arch = ARCHES.get(arch.lower(), arch.lower())

    with open(args.map, encoding="utf-8", errors="replace") as f:
        modules = {"Megler.exe": maps.from_msvc_map(f.read(), name)}
    if args.core:
        with open(args.core, "rb") as f:
            modules["megler-core.so"] = maps.from_elf(f.read(), os.path.basename(args.core))
    doc = maps.index(version, arch, modules)
    maps.Index(doc)  # it reads back
    path = os.path.join(args.out, version, arch + ".json")
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        json.dump(doc, f, indent=2)
        f.write("\n")
    for mod, m in modules.items():
        print(f"{mod}: code {', '.join(f'{lo}..{hi}' for lo, hi in m['code'])}, image to {m['image_end']}")
    print(f"written {path}  ->  logs repo: {maps.path_of(version, arch)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
