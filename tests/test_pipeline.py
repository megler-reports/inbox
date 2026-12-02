import datetime as dt
import io
import json
import unittest
import zipfile

from cryptography.hazmat.primitives.asymmetric import rsa

from tests import helpers as h
from worker import config, policy
from worker.memory import MemoryBackend
from worker.pipeline import Worker

LATER = h.NOW + dt.timedelta(seconds=config.PARTS_TIMEOUT_S + 60)


class Pipeline(unittest.TestCase):
    def setUp(self):
        self.mem = h.fresh_backend()
        self.lines = []
        self.w = h.worker(self.mem, lines=self.lines)

    def run_report(self, report, **post):
        issue = report.post(self.mem, **post)
        return self.w.handle_issue(issue.number)

    def assert_rejected(self, outcome, code):
        self.assertEqual(outcome.code, "rejected:" + code, outcome.detail)
        self.assertIn(outcome.issue, self.mem.deleted)
        self.assertEqual(self.mem.site, [])
        self.assertFalse(any(p.startswith("logs/") for p in self.mem.logs))

    # --- the good path ---

    def test_accepted(self):
        r = h.Report()
        o = self.run_report(r)
        self.assertEqual(o.code, "accepted")
        self.assertIn(o.issue, self.mem.deleted)
        folder = "logs/2026/12/" + r.s["report_id"]
        for f in ("report.zip", "summary.json", "verdict.json"):
            self.assertIn(f"{folder}/{f}", self.mem.logs)
        self.assertEqual(json.loads(self.mem.logs[policy.id_path(r.s["report_id"])]),
                         {"path": folder, "published": "memory://site/1"})
        rate = json.loads(self.mem.logs[policy.rate_path(h.NOW.date())])
        self.assertEqual(rate["total"], 1)
        title, body, labels = self.mem.site[0]
        self.assertEqual(labels, ["report", "approved"])
        self.assertIn("com.example.notes", title)
        stored = json.loads(self.mem.logs[f"{folder}/summary.json"])
        self.assertNotIn("sig", stored)
        self.assertEqual(stored["device_key"]["kind"], "hello-attested")
        block = body.split("```json\n")[1].split("\n```")[0]
        pub = json.loads(block)
        self.assertNotIn("sig", pub)
        self.assertEqual(pub["device_key"], {"kind": "hello-attested"})
        self.assertEqual(pub["worker"]["verdict"], "accepted")
        self.assertEqual(body.count("```json"), 1)
        with zipfile.ZipFile(io.BytesIO(self.mem.logs[f"{folder}/report.zip"])) as z:
            self.assertEqual(sorted(z.namelist()), ["megler.log", "package.txt", "report.json"])
        verdict = json.loads(self.mem.logs[f"{folder}/verdict.json"])
        self.assertTrue(verdict["device_key"]["signed"])
        self.assertEqual(verdict["header"], r.header)
        self.assertEqual(self.mem.messages, [f"Report {r.s['report_id']}", f"Report {r.s['report_id']} published"])

    def test_all_logs_quarantined(self):
        log = h.fixture("sample-log", "megler.log")
        files = [("Megler/megler.log", log), ("MeglerApp.com.example.notes.abc/megler.log", log), ("summary.txt", b"x")]
        r = h.Report(files=files, key="none", mutate=lambda s: s.update(kind="all", app=["com.example.notes"]))
        o = self.run_report(r)
        self.assertEqual(o.code, "quarantined")
        title, body, labels = self.mem.site[0]
        self.assertEqual(labels, ["report", "quarantine"])
        self.assertIn("withheld", body)
        self.assertNotIn("Crashes when I open", body)
        self.assertIsNone(json.loads(body.split("```json\n")[1].split("\n```")[0])["comment"])

    def test_waiting_then_done(self):
        r = h.Report()
        issue = r.post(self.mem, parts=[])
        self.assertEqual(self.w.handle_issue(issue.number).code, "waiting")
        self.assertNotIn(issue.number, self.mem.deleted)
        for p in r.parts:
            self.mem.add_comment(issue.number, config.BOT_LOGIN, p)
        self.assertEqual(self.w.handle_issue(issue.number, last_part_event=True).code, "accepted")

    def test_gone(self):
        self.assertEqual(self.w.handle_issue(99).code, "gone")

    # --- rejections, each deleting the issue and keeping nothing ---

    def test_foreign_author(self):
        self.assert_rejected(self.run_report(h.Report(), author="someone"), "author")

    def test_shape(self):
        r = h.Report()
        issue = self.mem.add_issue("hello", r.body, config.BOT_LOGIN, h.NOW)
        self.assert_rejected(self.w.handle_issue(issue.number), "title")
        issue = self.mem.add_issue(r.title, "buy things", config.BOT_LOGIN, h.NOW)
        self.assert_rejected(self.w.handle_issue(issue.number), "body")

    def test_parts_timeout(self):
        r = h.Report()
        issue = r.post(self.mem, parts=[])
        late = h.worker(self.mem, now=LATER)
        self.assert_rejected(late.handle_issue(issue.number), "parts-missing")

    def test_ct_hash(self):
        r = h.Report(header_hook=lambda x: x["log"].update(ct_sha256="0" * 64))
        self.assert_rejected(self.run_report(r), "ct-hash")

    def test_signature(self):
        r = h.Report()
        r.s["status"] = "works"  # after the signature
        self.assert_rejected(self.run_report(r.seal()), "signature")

    def test_wrong_project_key(self):
        other = rsa.generate_private_key(public_exponent=65537, key_size=3072)
        r = h.Report()
        self.w.private_key = other
        self.assert_rejected(self.run_report(r), "decrypt")

    def test_header_mismatch(self):
        r = h.Report(header_hook=lambda x: x["megler"].update(version="0.1.0.845"))
        self.assert_rejected(self.run_report(r), "header-mismatch")

    def test_report_json_schema(self):
        r = h.Report(mutate=lambda s: s.update(status="amazing"), key="none")
        self.assert_rejected(self.run_report(r), "schema")

    def test_manifest(self):
        files = h.sample_files()
        r = h.Report(files=files, key="none")
        r.s["files"][0]["sha256"] = "0" * 64
        self.assert_rejected(self.run_report(r.seal()), "manifest")

    def test_public_body_is_routing_only(self):
        r = h.Report(mutate=lambda s: s.update(comment="my name is kumquat"))
        issue = r.post(self.mem)
        body = self.mem.issues[issue.number].body
        for private in ("kumquat", "com.example.notes", "Elite", "hello-attested", r.s["device_key"]["pub"][:16]):
            self.assertNotIn(private, body)
        self.assertEqual(self.w.handle_issue(issue.number).code, "accepted")
        self.assertIn("kumquat", self.mem.site[0][1])  # published once verified

    def test_not_megler_log(self):
        r = h.Report(files=h.change_log(lambda t: t.replace("Megler for Windows 10 Mobile", "Totally Real Log")))
        self.assert_rejected(self.run_report(r), "log-header")

    def test_desktop_refused(self):
        r = h.Report(files=h.change_log(lambda t: t.replace("Windows.Mobile", "Windows.Desktop")),
                     mutate=lambda s: s["os"].update(name="Windows.Desktop"))
        self.assert_rejected(self.run_report(r), "family")

    def test_crash_offset(self):
        r = h.Report(files=h.change_log(lambda t: t.replace("in Megler.exe+0x1dbe", "in Megler.exe+0x900000")))
        self.assert_rejected(self.run_report(r), "crash-offset")

    def test_replay(self):
        r = h.Report()
        self.assertEqual(self.run_report(r).code, "accepted")
        self.assert_rejected_again(self.run_report(r), "replay")

    def assert_rejected_again(self, outcome, code):
        self.assertEqual(outcome.code, "rejected:" + code)
        self.assertIn(outcome.issue, self.mem.deleted)
        self.assertEqual(len(self.mem.site), 1)

    def test_the_same_run_again_is_a_duplicate(self):
        self.assertEqual(self.run_report(h.Report(report_id="a" * 32)).code, "accepted")
        self.assert_rejected_again(self.run_report(h.Report(report_id="b" * 32)), "duplicate")

    def test_rate_limit(self):
        def other(i):  # a different run each time: package.txt's first line differs
            return [(n, (f"run {i}\n".encode() + d) if n == "package.txt" else d) for n, d in h.sample_files()]
        for i in range(config.RATE_PER_IDENTITY):
            self.assertEqual(self.run_report(h.Report(report_id=f"{i:032x}", files=other(i))).code, "accepted")
        self.assertEqual(self.run_report(h.Report(report_id="f" * 32)).code, "rejected:rate-limit")
        self.assertEqual(len(self.mem.site), config.RATE_PER_IDENTITY)
        # the next UTC day counts again
        tomorrow = h.worker(self.mem, now=h.NOW + dt.timedelta(days=1))
        r = h.Report(report_id="e" * 32)
        issue = r.post(self.mem, created=h.NOW + dt.timedelta(days=1))
        self.assertEqual(tomorrow.handle_issue(issue.number).code, "accepted")

    def test_global_limit(self):
        self.mem.logs[policy.rate_path(h.NOW.date())] = json.dumps({"total": config.RATE_GLOBAL, "by": {}}).encode()
        self.assert_rejected(self.run_report(h.Report()), "global-limit")

    def test_bans(self):
        r = h.Report()
        from worker import devicekey
        identity = devicekey.evaluate(r.s, h.TRUST, h.NOW).identity  # r.s is report.json
        self.mem.logs[policy.BANS_PATH] = json.dumps({"identities": {identity: "spam"}}).encode()
        self.assert_rejected(self.run_report(r), "banned")
        self.mem.logs[policy.BANS_PATH] = json.dumps({"packages": {"com.example.notes": "not an app"}}).encode()
        self.assert_rejected(self.run_report(h.Report(report_id="1" * 32)), "banned")

    # --- the rest ---

    def test_others_comments_ignored(self):
        r = h.Report()
        issue = r.post(self.mem, parts=[])
        self.mem.add_comment(issue.number, "someone", "part 1/1\nAAAA")
        self.mem.add_comment(issue.number, "someone", "great app!")
        for p in r.parts:
            self.mem.add_comment(issue.number, config.BOT_LOGIN, p)
        self.assertEqual(self.w.handle_issue(issue.number).code, "accepted")

    def test_scrubbed_again(self):
        r = h.Report(files=h.change_log(lambda t: t + "10:00:06.000 I D/Notes: hello jane.doe@example.com\n"))
        o = self.run_report(r)
        self.assertEqual(o.code, "accepted")
        folder = "logs/2026/12/" + r.s["report_id"]
        verdict = json.loads(self.mem.logs[f"{folder}/verdict.json"])
        self.assertEqual(verdict["rescrubbed"], 1)
        with zipfile.ZipFile(io.BytesIO(self.mem.logs[f"{folder}/report.zip"])) as z:
            self.assertNotIn(b"jane.doe", z.read("megler.log"))
        self.assertIn("1 more values removed", self.mem.site[0][1])

    def test_conflict_retried(self):
        self.mem.conflicts_to_give = 2
        self.assertEqual(self.run_report(h.Report()).code, "accepted")

    def test_publish_failed_then_finished(self):
        r = h.Report()
        issue = r.post(self.mem)
        real = self.mem.create_site_issue

        def broken(*a):
            raise RuntimeError("GitHub is down")
        self.mem.create_site_issue = broken
        with self.assertRaises(RuntimeError):
            self.w.handle_issue(issue.number)
        self.assertIn(issue.number, self.mem.issues)
        self.mem.create_site_issue = real
        o = self.w.handle_issue(issue.number)
        self.assertEqual((o.code, o.detail), ("accepted", "finished an earlier run"))
        self.assertEqual(len(self.mem.site), 1)
        self.assertIn(issue.number, self.mem.deleted)

    def test_error_gives_up_after_a_while(self):
        r = h.Report()
        issue = r.post(self.mem)
        self.mem.create_site_issue = lambda *a: (_ for _ in ()).throw(RuntimeError("down"))
        old = h.worker(self.mem, now=h.NOW + dt.timedelta(seconds=config.ERROR_GIVE_UP_S + 1))
        o = old.handle_issue(issue.number)
        self.assertEqual(o.code, "rejected:error")
        self.assertIn(issue.number, self.mem.deleted)

    def test_sweep(self):
        stale = h.Report(report_id="a" * 32).post(self.mem, parts=[])
        foreign = self.mem.add_issue("hi", "spam", "someone", LATER)
        lost = h.Report(report_id="b" * 32).post(self.mem)
        fresh = h.Report(report_id="c" * 32).post(self.mem, parts=[], created=LATER)
        w = h.worker(self.mem, now=LATER)
        codes = {o.issue: o.code for o in w.sweep()}
        self.assertEqual(codes[stale.number], "rejected:parts-missing")
        self.assertEqual(codes[foreign.number], "rejected:author")
        self.assertEqual(codes[lost.number], "accepted")
        self.assertNotIn(fresh.number, codes)
        self.assertEqual(list(self.mem.issues), [fresh.number])

    def test_prints_nothing_of_the_log(self):
        secret_line = "10:00:06.000 I D/Notes: the secret word is pineapple-42"
        r = h.Report(files=h.change_log(lambda t: t + secret_line + "\n"),
                     mutate=lambda s: s.update(comment="my comment with words: kumquat"))
        self.run_report(r)
        bad = h.Report(report_id="2" * 32, files=h.change_log(lambda t: t.replace("I shell: phone: HP", "I x: pineapple HP")))
        self.run_report(bad)
        said = "\n".join(self.lines)
        for word in ("pineapple", "kumquat", "Example Notes", "Elite"):
            self.assertNotIn(word, said)
        self.assertEqual(len(self.lines), 2)


if __name__ == "__main__":
    unittest.main()
