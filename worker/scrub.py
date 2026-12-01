"""The scrubber: shared/scrub-rules.json applied as protocol-v1.md says, the Python side of what Megler does in C++.

    python -m worker.scrub FILE...      writes FILE.scrubbed next to each file and says how many items of each kind went
"""

from __future__ import annotations

import collections
import json
import os
import re
import sys
from dataclasses import dataclass
from typing import Counter, Dict, Iterable, List, Optional, Tuple

RULES_PATH = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "shared", "scrub-rules.json")


@dataclass(frozen=True)
class Rule:
    id: str
    kind: str
    pattern: "re.Pattern[str]"
    only: Optional["re.Pattern[str]"]
    keep: Optional["re.Pattern[str]"]


class Scrubber:
    def __init__(self, rules_path: str = RULES_PATH):
        with open(rules_path, encoding="utf-8") as f:
            doc = json.load(f)
        if doc.get("format") != "megler-scrub-rules" or doc.get("version") != 1:
            raise ValueError("not a version 1 megler-scrub-rules file")
        self.always_keep = re.compile(doc["always_keep"], re.ASCII)
        echo = doc["echo"]
        self.echo_kinds = frozenset(echo["kinds"])
        self.echo_min_bytes = int(echo["min_bytes"])
        self.echo_boundary = re.compile(echo["boundary"], re.ASCII)
        self.protect = re.compile(doc["protect"], re.ASCII)
        self.rules: List[Rule] = []
        for r in doc["rules"]:
            flags = re.ASCII | (re.IGNORECASE if r.get("icase") else 0)
            pattern = re.compile(r["pattern"], flags)
            if pattern.groups != 3:
                raise ValueError(f"rule {r['id']}: {pattern.groups} groups, not 3")
            self.rules.append(Rule(
                id=r["id"], kind=r["kind"], pattern=pattern,
                only=re.compile(r["only"], flags) if r.get("only") else None,
                keep=re.compile(r["keep"], flags) if r.get("keep") else None))

    def _line(self, line: str, counts: Counter[str], learned: Dict[str, str]) -> str:
        if self.protect.search(line):
            return line
        for rule in self.rules:
            def replace(m: "re.Match[str]", rule: Rule = rule) -> str:
                value = m.group(2)
                if (rule.only is not None and rule.only.fullmatch(value) is None) or \
                        (rule.keep is not None and rule.keep.fullmatch(value) is not None) or \
                        self.always_keep.fullmatch(value) is not None:
                    return m.group(0)
                counts[rule.kind] += 1
                if rule.kind in self.echo_kinds:
                    v = value[1:-1] if len(value) >= 2 and value[0] == '"' and value[-1] == '"' else value
                    if len(v.encode("utf-8")) >= self.echo_min_bytes and self.always_keep.fullmatch(v) is None:
                        learned.setdefault(v, rule.kind)
                return (m.group(1) or "") + "[removed:" + rule.kind + "]" + (m.group(3) or "")
            line = rule.pattern.sub(replace, line)
        return line

    def _echo(self, line: str, values: List[Tuple[str, str]], counts: Counter[str]) -> str:
        if self.protect.search(line):
            return line
        for value, kind in values:
            if value not in line:
                continue
            out = []
            pos = 0
            while True:
                at = line.find(value, pos)
                if at < 0:
                    break
                end = at + len(value)
                if (at > 0 and self.echo_boundary.fullmatch(line[at - 1])) or \
                        (end < len(line) and self.echo_boundary.fullmatch(line[end])):
                    out.append(line[pos:at + 1])
                    pos = at + 1
                    continue
                out.append(line[pos:at])
                out.append("[removed:" + kind + "]")
                counts[kind] += 1
                pos = end
            out.append(line[pos:])
            line = "".join(out)
        return line

    def scrub(self, text: str) -> Tuple[str, Counter[str]]:
        """The text scrubbed, and how many values of each kind were removed."""
        counts: Counter[str] = collections.Counter()
        learned: Dict[str, str] = {}
        lines = []
        for line in text.split("\n"):
            cr = line.endswith("\r")
            body = line[:-1] if cr else line
            lines.append((self._line(body, counts, learned), cr))
        if learned:
            values = sorted(learned.items(), key=lambda kv: (-len(kv[0].encode("utf-8")), kv[0].encode("utf-8")))
            lines = [(self._echo(body, values, counts), cr) for body, cr in lines]
        return "\n".join(body + ("\r" if cr else "") for body, cr in lines), counts

    def scrub_text(self, text: str) -> str:
        return self.scrub(text)[0]


def decode_log(data: bytes) -> str:
    """A log's bytes as text: UTF-8 (a BOM dropped), bytes that are not UTF-8 kept as U+FFFD."""
    if data.startswith(b"\xef\xbb\xbf"):
        data = data[3:]
    return data.decode("utf-8", errors="replace")


_default: Optional[Scrubber] = None


def default() -> Scrubber:
    global _default
    if _default is None:
        _default = Scrubber()
    return _default


def main(argv: Iterable[str]) -> int:
    paths = list(argv)
    if not paths:
        print(__doc__.strip(), file=sys.stderr)
        return 2
    s = default()
    for path in paths:
        with open(path, "rb") as f:
            text, counts = s.scrub(decode_log(f.read()))
        with open(path + ".scrubbed", "w", encoding="utf-8", newline="") as f:
            f.write(text)
        said = ", ".join(f"{k} {n}" for k, n in sorted(counts.items())) or "nothing"
        print(f"{path}: removed {said}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
