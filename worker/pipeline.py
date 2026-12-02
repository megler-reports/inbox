"""One inbox issue from opened to deleted (protocol-v1.md, "The worker"). Prints one line per issue: its number, the
report id and an outcome code -- never anything from the log or the comment."""

from __future__ import annotations

import datetime as dt
import json
import time
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional

from . import archive, config, devicekey, envelope, logcheck, maps, policy, publish, scrub, summary as summ, tpm
from .backend import Backend, Conflict, Issue
from .errors import Reject

RETRIES = 6


@dataclass
class Outcome:
    issue: int
    report_id: Optional[str]
    code: str                       # accepted | quarantined | waiting | gone | ignored | rejected:<code>
    detail: str = ""
    site_url: Optional[str] = None

    def line(self) -> str:
        return f"#{self.issue} {self.report_id or '-'}: {self.code}" + (f" ({self.detail})" if self.detail else "")


@dataclass
class Worker:
    backend: Backend
    private_key: object
    trust: tpm.Trust = field(default_factory=tpm.Trust.load)
    now: Callable[[], dt.datetime] = lambda: dt.datetime.now(dt.timezone.utc)
    sleep: Callable[[float], None] = time.sleep
    run_url: Optional[str] = None
    scrubber: scrub.Scrubber = field(default_factory=scrub.default)
    log: Callable[[str], None] = print

    # --- entry points ---

    def handle_issue(self, number: int, *, last_part_event: bool = False) -> Outcome:
        issue = self.backend.get_issue(number)
        if issue is None:
            return self._say(Outcome(number, None, "gone"))
        return self._say(self._guarded(issue, last_part_event))

    def sweep(self, min_age_s: int = 120) -> List[Outcome]:
        """Every open issue older than min_age_s: processed again (a lost event), or deleted once its parts time out."""
        out = []
        for issue in self.backend.list_open_issues():
            if (self.now() - issue.created_at).total_seconds() >= min_age_s or issue.author != config.BOT_LOGIN:
                try:
                    out.append(self._say(self._guarded(issue, False)))
                except Exception as e:  # one issue's trouble does not stop the others
                    out.append(self._say(Outcome(issue.number, None, "error", type(e).__name__)))
        return out

    def _guarded(self, issue: Issue, last_part_event: bool) -> Outcome:
        """An unexpected failure (GitHub's API, a bug) leaves the issue for a later run, until it is too old: then it
        goes too, so the inbox never keeps anything for long. Only the exception's type is said, never its text."""
        try:
            return self._handle(issue, last_part_event)
        except Exception as e:
            if (self.now() - issue.created_at).total_seconds() < config.ERROR_GIVE_UP_S:
                self.log(f"#{issue.number}: {type(e).__name__}; left for a later run")
                raise
            self._delete(issue)
            return Outcome(issue.number, None, "rejected:error", type(e).__name__)

    def _say(self, o: Outcome) -> Outcome:
        self.log(o.line())
        return o

    # --- the steps ---

    def _handle(self, issue: Issue, last_part_event: bool) -> Outcome:
        report_id = None
        try:
            if issue.author != config.BOT_LOGIN:
                raise Reject("author", "not the bot's issue")
            report_id = summ.parse_title(issue.title)
            header = summ.parse_body(issue.body)
            summ.check_header(header, report_id, issue.created_at)
            blob = self._parts(issue, header, last_part_event)
            if blob is None:
                age = (self.now() - issue.created_at).total_seconds()
                if age < config.PARTS_TIMEOUT_S:
                    return Outcome(issue.number, report_id, "waiting")
                raise Reject("parts-missing", f"not all {header['log']['parts']} parts after {int(age)} s")
            return self._process(issue, report_id, header, blob)
        except Reject as r:
            self._delete(issue)
            return Outcome(issue.number, report_id, "rejected:" + r.code, r.detail)

    def _parts(self, issue: Issue, header: dict, last_part_event: bool) -> Optional[bytes]:
        parts = header["log"]["parts"]
        blob = summ.assemble(self.backend.list_comments(issue.number), parts)
        if blob is None and last_part_event:
            for wait in config.LAST_PART_RETRY_S:
                self.sleep(wait)
                blob = summ.assemble(self.backend.list_comments(issue.number), parts)
                if blob is not None:
                    break
        return blob

    def _process(self, issue: Issue, report_id: str, header: dict, blob: bytes) -> Outcome:
        if envelope.sha256_hex(blob) != header["log"]["ct_sha256"]:
            raise Reject("ct-hash", "the parts' SHA-256 is not log.ct_sha256")
        head = self.backend.logs_head()
        marker = self.backend.logs_read(policy.id_path(report_id), head)
        if marker is not None:
            return self._finish_earlier(issue, report_id, json.loads(marker), head)
        rate = policy.load_json(self.backend.logs_read(policy.rate_path(self.now().date()), head), {})
        policy.check_global(rate)

        plaintext = envelope.decrypt(blob, self.private_key)
        if len(plaintext) > config.MAX_PLAINTEXT:
            raise Reject("envelope", "the plaintext is too big")
        files, s = archive.read(plaintext, header["kind"])
        summ.check_report(s, header)
        key = devicekey.evaluate(s, self.trust, self.now())
        bans = policy.load_json(self.backend.logs_read(policy.BANS_PATH, head), {})
        packages = [s["app"]["package"]] if s["kind"] == "app" else list(s["app"])
        policy.check_ban(bans, key.identity, packages)
        policy.check_rate(rate, key.identity)
        findings = logcheck.check(files, s, self._map_check(head))

        rescrubbed = 0
        clean: List = []
        for name in sorted(files):
            text, counts = self.scrubber.scrub(archive.text_of(files[name])[0])
            rescrubbed += sum(counts.values())
            clean.append((name, text.encode("utf-8")))
        comment = s.get("comment")
        if comment:
            c2, counts = self.scrubber.scrub(comment)
            rescrubbed += sum(counts.values())
            s = dict(s, comment=c2)
        run = policy.run_key(s["kind"], packages, [(n, t.decode("utf-8")) for n, t in clean])
        earlier = self.backend.logs_read(policy.run_path(run), head)
        if earlier is not None:
            raise Reject("duplicate", "the same run was reported before as " + json.loads(earlier).get("report_id", "?"))
        # What is kept: the report as checked, its comment scrubbed again, its files list for the files scrubbed
        # again, and no signature (it was over what Megler sent; verdict.json says it verified).
        kept = {k: v for k, v in s.items() if k != "sig"}
        kept["files"] = archive.files_list(clean)
        zipped = archive.build(clean, kept)

        quarantined = bool(key.quarantine)
        verdict = {
            "verdict": "quarantined" if quarantined else "accepted",
            "quarantine": key.quarantine,
            "notes": findings.notes + ([f"no map index for {', '.join(sorted(findings.maps_missing))}: offsets unchecked"]
                                       if findings.maps_missing else []),
            "device_key": {"kind": key.kind, "attested": key.attested, "signed": "sig" in s,
                           "identity": key.identity, **key.details},
            "offsets_checked": findings.offsets_checked,
            "rescrubbed": rescrubbed,
            "unverified": sorted(findings.unverified),
            "header": header,
            "inbox_issue": issue.number,
            "received": issue.created_at.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "run": self.run_url,
        }
        folder = policy.log_dir(report_id, issue.created_at)
        stored = {
            f"{folder}/report.zip": zipped,
            f"{folder}/summary.json": json.dumps(kept, indent=2, ensure_ascii=False).encode("utf-8") + b"\n",
            f"{folder}/verdict.json": json.dumps(verdict, indent=2).encode("utf-8") + b"\n",
        }
        self._store(report_id, key.identity, folder, stored, run)

        title = publish.title(kept)
        body = publish.body(kept, header, verdict, folder, len(clean), sum(len(d) for _, d in clean),
                            findings.unverified)
        labels = [config.SITE_LABEL] + ([config.SITE_LABEL_QUARANTINE] if quarantined else [])
        # A report of one app whose device key Windows attested goes into the table at once (the owner's choice,
        # 2026-12-02); the owner can still label it rejected. Quarantined reports and reports of all logs wait.
        if not quarantined and kept.get("kind") == "app":
            labels.append(config.SITE_LABEL_APPROVED)
        url = self.backend.create_site_issue(title, body, labels)
        self._mark_published(report_id, folder, url)
        self._delete(issue)
        return Outcome(issue.number, report_id, verdict["verdict"], f"{len(clean)} files", url)

    def _map_check(self, head: str) -> logcheck.MapCheck:
        cache: Dict[tuple, Optional[maps.Index]] = {}

        def check(version: str, arch: str, module: str, offset: int, code: bool) -> Optional[bool]:
            if (version, arch) not in cache:
                raw = self.backend.logs_read(maps.path_of(version, arch), head)
                cache[(version, arch)] = maps.Index.loads(raw.decode("utf-8")) if raw else None
            ix = cache[(version, arch)]
            return None if ix is None else ix.inside(module, offset, code)
        return check

    def _store(self, report_id: str, identity: str, folder: str, stored: Dict[str, bytes], run: str = "") -> None:
        """One append-only commit: the report's files, its id marker, and the day's count. Optimistic: if the branch
        moved, read the id and the count again and retry."""
        for _ in range(RETRIES):
            head = self.backend.logs_head()
            if self.backend.logs_read(policy.id_path(report_id), head) is not None:
                raise Reject("replay", "stored meanwhile by another run")
            if run and self.backend.logs_read(policy.run_path(run), head) is not None:
                raise Reject("duplicate", "the same run was stored meanwhile")
            day = self.now().date()
            rate = policy.load_json(self.backend.logs_read(policy.rate_path(day), head), {})
            policy.check_rate(rate, identity)
            files = dict(stored)
            files[policy.id_path(report_id)] = json.dumps({"path": folder, "published": None}).encode("utf-8") + b"\n"
            if run:
                files[policy.run_path(run)] = json.dumps({"report_id": report_id}).encode("utf-8") + b"\n"
            files[policy.rate_path(day)] = json.dumps(policy.count(rate, identity), indent=1, sort_keys=True).encode("utf-8") + b"\n"
            try:
                self.backend.logs_commit(head, files, f"Report {report_id}")
                return
            except Conflict:
                self.sleep(1)
        raise RuntimeError("the logs repo kept moving")

    def _mark_published(self, report_id: str, folder: str, url: str) -> None:
        for _ in range(RETRIES):
            head = self.backend.logs_head()
            try:
                self.backend.logs_commit(head, {policy.id_path(report_id): json.dumps(
                    {"path": folder, "published": url}).encode("utf-8") + b"\n"}, f"Report {report_id} published")
                return
            except Conflict:
                self.sleep(1)
        raise RuntimeError("the logs repo kept moving")

    def _finish_earlier(self, issue: Issue, report_id: str, marker: dict, head: str) -> Outcome:
        """The id is stored already: a replay, unless it is this very issue whose run stopped before publishing."""
        folder = marker.get("path", "")
        verdict_raw = self.backend.logs_read(f"{folder}/verdict.json", head) if folder else None
        verdict = json.loads(verdict_raw) if verdict_raw else {}
        if verdict.get("inbox_issue") != issue.number:
            raise Reject("replay", "this report_id was stored before")
        url = marker.get("published")
        if not url:
            kept = json.loads(self.backend.logs_read(f"{folder}/summary.json", head) or b"{}")
            zipped = self.backend.logs_read(f"{folder}/report.zip", head) or b""
            files = archive.read(zipped, kept.get("kind", "app"))[0] if zipped else {}
            body = publish.body(kept, verdict.get("header", {}), verdict, folder, len(files),
                                sum(map(len, files.values())), set(verdict.get("unverified", [])))
            labels = [config.SITE_LABEL] + ([config.SITE_LABEL_QUARANTINE] if verdict.get("verdict") == "quarantined" else [])
            url = self.backend.create_site_issue(publish.title(kept), body, labels)
            self._mark_published(report_id, folder, url)
        self._delete(issue)
        return Outcome(issue.number, report_id, verdict.get("verdict", "accepted"), "finished an earlier run", url)

    def _delete(self, issue: Issue) -> None:
        self.backend.delete_issue(issue)
