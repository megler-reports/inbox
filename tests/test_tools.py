import base64
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest

from cryptography.hazmat.primitives import serialization

from tests import helpers as h
from tests import test_logcheck
from worker import envelope, maps
from worker.__main__ import key_fingerprint

TOOLS = os.path.join(h.ROOT, "tools")


def run(*args, cwd):
    return subprocess.run([sys.executable, *args], cwd=cwd, capture_output=True, text=True, timeout=120)


class Tools(unittest.TestCase):
    def test_make_project_key(self):
        with tempfile.TemporaryDirectory() as d:
            p = run(os.path.join(TOOLS, "make-project-key.py"), "--out", "k", cwd=d)
            self.assertEqual(p.returncode, 0, p.stderr)
            folder = os.path.join(d, "k")
            self.assertEqual(sorted(os.listdir(folder)), ["megler-project-key.private.pem",
                                                          "megler-project-key.public.bcrypt.b64",
                                                          "megler-project-key.public.pem"])
            key = envelope.load_private_key(open(os.path.join(folder, "megler-project-key.private.pem"), "rb").read())
            pub = envelope.load_public_key(open(os.path.join(folder, "megler-project-key.public.pem"), "rb").read())
            self.assertEqual(key.public_key().public_numbers(), pub.public_numbers())
            blob = base64.b64decode(open(os.path.join(folder, "megler-project-key.public.bcrypt.b64"), "rb").read())
            self.assertEqual(blob, envelope.bcrypt_public_blob(pub))
            self.assertIn(key_fingerprint(key), p.stdout)
            self.assertIn("LOG_PRIVATE_KEY", p.stdout)
            again = run(os.path.join(TOOLS, "make-project-key.py"), "--out", "k", cwd=d)
            self.assertNotEqual(again.returncode, 0)  # never over an existing key

    def test_make_map_index(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "Megler_9.9.9.9.map"), "w") as f:
                f.write(test_logcheck.Maps.MAP)
            with open(os.path.join(d, "Megler_9.9.9.9.txt"), "w") as f:
                f.write("arch=arm xbox=0 auto=none java=1 libcore=1\n")
            p = run(os.path.join(TOOLS, "make-map-index.py"), "--map", "Megler_9.9.9.9.map", "--out", "maps", cwd=d)
            self.assertEqual(p.returncode, 0, p.stderr)
            doc = json.load(open(os.path.join(d, "maps", "9.9.9.9", "arm.json")))
            self.assertEqual(doc["megler"], "9.9.9.9")
            self.assertTrue(maps.Index(doc).inside("Megler.exe", 0x2000, True))

    def test_send_test_report_builds_a_quarantined_report(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location("send_test_report", os.path.join(TOOLS, "send-test-report.py"))
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        title, body, parts, s = mod.build(h.PROJECT.public_key(), h.NOW)
        mem = h.fresh_backend()
        issue = mem.add_issue(title, body, "megler-reports-bot", h.NOW)
        for p in parts:
            mem.add_comment(issue.number, "megler-reports-bot", p)
        self.assertEqual(h.worker(mem).handle_issue(issue.number).code, "quarantined")
        p = run(os.path.join(TOOLS, "send-test-report.py"), "--public-key",
                os.path.join(h.KEYS, "TEST-ONLY-project-key.public.pem"), "--dry-run", cwd=h.ROOT)
        self.assertEqual(p.returncode, 0, p.stderr)

    def test_check_command_on_the_fixtures(self):
        args = ["-m", "worker", "check", os.path.join(h.FIX, "report-app"), "--key",
                os.path.join(h.KEYS, "TEST-ONLY-project-key.private.pem"), "--trust", os.path.join(h.FIX, "trust"),
                "--maps", os.path.join(h.FIX, "maps"), "--now", "2026-12-01T10:01:00Z"]
        p = run(*args, cwd=h.ROOT)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("accepted", p.stdout.splitlines()[0])


if __name__ == "__main__":
    unittest.main()
