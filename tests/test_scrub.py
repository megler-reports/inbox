import json
import os
import re
import unittest

from worker.scrub import RULES_PATH, Scrubber, decode_log

HERE = os.path.dirname(os.path.abspath(__file__))
CASES = os.path.join(os.path.dirname(HERE), "shared", "scrub-cases.json")


class ScrubCases(unittest.TestCase):
    """shared/scrub-cases.json: the cases Megler's C++ scrubber is held to as well."""

    @classmethod
    def setUpClass(cls):
        cls.s = Scrubber()
        with open(CASES, encoding="utf-8") as f:
            cls.doc = json.load(f)

    def test_cases(self):
        self.assertEqual(self.doc["format"], "megler-scrub-cases")
        for case in self.doc["cases"]:
            with self.subTest(case["id"]):
                self.assertEqual(self.s.scrub_text(case["in"]), case["out"])

    def test_twice_is_once(self):
        for case in self.doc["cases"]:
            with self.subTest(case["id"]):
                self.assertEqual(self.s.scrub_text(case["out"]), case["out"])

    def test_every_rule_is_exercised(self):
        removed = set(re.findall(r"\[removed:([a-z0-9-]+)\]", "\n".join(c["out"] for c in self.doc["cases"])))
        with open(RULES_PATH, encoding="utf-8") as f:
            kinds = {r["kind"] for r in json.load(f)["rules"]}
        self.assertEqual(kinds - removed, set(), "kinds no case removes")

    def test_case_ids_unique(self):
        ids = [c["id"] for c in self.doc["cases"]]
        self.assertEqual(len(ids), len(set(ids)))


class ScrubRulesPortable(unittest.TestCase):
    """The rules keep to the regex subset protocol-v1.md names, so std::regex (ECMAScript) gives what Python gives."""

    # Checked on the pattern with its classes' contents taken out (ESCAPES) and its escapes too (SYNTAX).
    ESCAPES = [
        (r"\\[1-9]", "backreference"),
        (r"\\[sSdDwWBpPkcxu0]", "an escape outside the subset"),
    ]
    SYNTAX = [
        (r"\(\?<?[=!]", "lookaround"),
        (r"\(\?P?<", "named group"),
        (r"[*+?}]\?", "lazy quantifier"),
        (r"\(\?[aiLmsux]", "inline flags"),
        (r"\.", "an unescaped '.'"),
    ]
    CLASS = [
        (r"\[:[a-z]+:\]|\[[.=]", "POSIX class or collating element"),
        (r"\\[sSdDwWbBpP]", "an escape outside the subset in a class"),
        (r"[^\x00-\x7f]", "non-ASCII member"),
    ]

    @classmethod
    def setUpClass(cls):
        with open(RULES_PATH, encoding="utf-8") as f:
            cls.doc = json.load(f)

    @staticmethod
    def _split(p):
        """(the pattern with each class as [C], the same with each escape as E too, the classes' contents)."""
        a, b, classes = [], [], []
        i = 0
        while i < len(p):
            c = p[i]
            if c == "\\":
                a.append(p[i:i + 2])
                b.append("E")
                i += 2
            elif c == "[":
                j = i + 1
                if j < len(p) and p[j] == "^":
                    j += 1
                if j < len(p) and p[j] == "]":
                    j += 1
                while p[j] != "]":
                    j += 2 if p[j] == "\\" else 1
                classes.append(p[i + 1:j])
                a.append("[C]")
                b.append("[C]")
                i = j + 1
            else:
                a.append(c)
                b.append(c)
                i += 1
        return "".join(a), "".join(b), classes

    def test_subset(self):
        for r in self.doc["rules"]:
            for field in ("pattern", "only", "keep"):
                p = r.get(field)
                if not p:
                    continue
                with self.subTest(rule=r["id"], field=field):
                    self.assertTrue(p.isascii(), "non-ASCII in a pattern")
                    escapes, syntax, classes = self._split(p)
                    for bad, what in self.ESCAPES:
                        self.assertIsNone(re.search(bad, escapes), what)
                    for bad, what in self.SYNTAX:
                        self.assertIsNone(re.search(bad, syntax), what)
                    for body in classes:
                        for bad, what in self.CLASS:
                            self.assertIsNone(re.search(bad, body), what)
                        self.assertNotIn("[", body.replace("\\[", ""), "an unescaped [ in a class")

    def test_three_groups(self):
        for r in self.doc["rules"]:
            with self.subTest(rule=r["id"]):
                self.assertEqual(re.compile(r["pattern"]).groups, 3)

    def test_kinds_are_plain(self):
        for r in self.doc["rules"]:
            self.assertRegex(r["kind"], r"^[a-z][a-z0-9-]*$")
        for k in self.doc["echo"]["kinds"]:
            self.assertIn(k, {r["kind"] for r in self.doc["rules"]})


class ScrubMore(unittest.TestCase):
    def setUp(self):
        self.s = Scrubber()

    def test_counts(self):
        text, counts = self.s.scrub('x {"name":"TankFan2077","dbid":512345678} TankFan2077\n')
        self.assertEqual(counts["account"], 2)
        self.assertEqual(counts["account-id"], 1)
        self.assertNotIn("TankFan2077", text)

    def test_decode(self):
        self.assertEqual(decode_log(b"\xef\xbb\xbfab\xffc"), "ab�c")

    def test_long_line_is_quick(self):
        import time
        line = "06:58:19.015 I x: " + ("Ab0-" * 20000) + " token=" + "z" * 50000
        t = time.time()
        out = self.s.scrub_text(line)
        self.assertLess(time.time() - t, 5.0)
        self.assertTrue(out.endswith("token=[removed:secret]"))


if __name__ == "__main__":
    unittest.main()
