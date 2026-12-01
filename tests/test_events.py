import contextlib
import datetime as dt
import io
import json
import os
import tempfile
import unittest

from tests import helpers as h
from worker import config
from worker.__main__ import cmd_event


class Events(unittest.TestCase):
    """What the workflow's events make the worker do (python -m worker event)."""

    def setUp(self):
        self.mem = h.fresh_backend()
        self.lines = []
        self.dir = tempfile.TemporaryDirectory()

    def tearDown(self):
        self.dir.cleanup()

    def event(self, name, payload):
        path = os.path.join(self.dir.name, "event.json")
        with open(path, "w", encoding="utf-8") as f:
            json.dump(payload, f)
        w = h.worker(self.mem, lines=self.lines)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = cmd_event(lambda: w, {"GITHUB_EVENT_NAME": name, "GITHUB_EVENT_PATH": path})
        self.printed = out.getvalue()
        return code

    def issue_payload(self, issue, **more):
        return {"number": issue.number, "user": {"login": issue.author}, **more}

    def test_opened_with_parts_already_in(self):
        issue = h.Report().post(self.mem)
        self.assertEqual(self.event("issues", {"action": "opened", "issue": self.issue_payload(issue)}), 0)
        self.assertIn(issue.number, self.mem.deleted)
        self.assertEqual(len(self.mem.site), 1)

    def test_last_part_comment(self):
        r = h.Report()
        issue = r.post(self.mem)
        payload = {"action": "created", "issue": self.issue_payload(issue),
                   "comment": {"user": {"login": config.BOT_LOGIN}, "body": r.parts[-1]}}
        self.event("issue_comment", payload)
        self.assertEqual(len(self.mem.site), 1)

    def test_strangers_comment_on_a_report(self):
        issue = h.Report().post(self.mem, parts=[])
        payload = {"action": "created", "issue": self.issue_payload(issue),
                   "comment": {"user": {"login": "someone"}, "body": "hi"}}
        self.event("issue_comment", payload)
        self.assertNotIn(issue.number, self.mem.deleted)
        self.assertIn("left alone", self.printed)

    def test_strangers_issue(self):
        issue = self.mem.add_issue("hello", "buy", "someone", h.NOW)
        self.event("issues", {"action": "opened", "issue": self.issue_payload(issue)})
        self.assertIn(issue.number, self.mem.deleted)
        self.assertEqual(self.mem.site, [])

    def test_opened_also_clears_stale_issues(self):
        old = h.Report(report_id="a" * 32).post(self.mem, parts=[],
                                                created=h.NOW - dt.timedelta(seconds=config.PARTS_TIMEOUT_S + 1))
        issue = h.Report().post(self.mem)
        self.event("issues", {"action": "opened", "issue": self.issue_payload(issue)})
        self.assertIn(old.number, self.mem.deleted)

    def test_schedule_sweeps(self):
        lost = h.Report().post(self.mem, created=h.NOW - dt.timedelta(seconds=config.SWEEP_MIN_AGE_S + 1))
        self.assertEqual(self.event("schedule", {}), 0)
        self.assertIn(lost.number, self.mem.deleted)
        self.assertIn("project key: " + __import__("worker.__main__", fromlist=["x"]).key_fingerprint(h.PROJECT),
                      self.printed)


class Failures(unittest.TestCase):
    def test_a_failure_never_prints_its_message(self):
        import worker.__main__ as m
        real = m.main

        def boom(argv):
            int("pineapple-from-a-log", 16)
        m.main = boom
        err = io.StringIO()
        try:
            with contextlib.redirect_stderr(err):
                self.assertEqual(m.guarded_main([]), 1)
        finally:
            m.main = real
        self.assertIn("ValueError", err.getvalue())
        self.assertNotIn("pineapple", err.getvalue())


if __name__ == "__main__":
    unittest.main()
