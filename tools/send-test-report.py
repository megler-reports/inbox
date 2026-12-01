#!/usr/bin/env python3
"""Sends one test report to megler-reports/inbox, as Megler would, to see the whole way work once it is set up
(SETUP.md, "First run"). FOR THE OWNER; it posts to GitHub.

    python tools/send-test-report.py --public-key megler-project-key.public.pem --token-file report-token.txt

The report is the sample log of shared/fixtures (a made-up app, com.example.notes, on an HP Elite x3), encrypted to the
project's real PUBLIC key, without a device key -- so the worker should store it, publish it labelled `report` and
`quarantine`, and delete the inbox issue. --dry-run makes it and prints its shape without posting.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import secrets
import sys
import time
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from worker import archive, config, envelope, summary as summ  # noqa: E402

FIX = os.path.join(ROOT, "shared", "fixtures")


def build(public_key, now: dt.datetime):
    """(title, body, parts, summary) of a test report encrypted to public_key."""
    report_id = secrets.token_hex(16)
    files = []
    for name in ("megler.log", "package.txt"):
        with open(os.path.join(FIX, "sample-log", name), "rb") as f:
            files.append((name, f.read()))
    plaintext = archive.build(files, report_id)
    blob = envelope.encrypt(plaintext, public_key)
    parts = summ.split_blob(blob)
    with open(os.path.join(FIX, "report-app", "summary.json"), encoding="utf-8") as f:
        s = json.load(f)
    s.pop("sig", None)
    s.update(report_id=report_id, created=now.strftime("%Y-%m-%dT%H:%M:%SZ"), device_key={"kind": "none"},
             comment="A test report sent by tools/send-test-report.py.",
             log={"enc": config.ENC, "parts": len(parts), "ct_sha256": hashlib.sha256(blob).hexdigest(),
                  "pt_size": len(plaintext)})
    summ.check_summary(s, report_id, now)
    return f"report v1 {report_id}", summ.issue_body(s), parts, s


def post(token: str, path: str, body: dict) -> dict:
    req = urllib.request.Request("https://api.github.com" + path, data=json.dumps(body).encode("utf-8"), method="POST",
                                 headers={"Authorization": "Bearer " + token, "Accept": "application/vnd.github+json",
                                          "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "megler-test-report",
                                          "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=60) as resp:
        return json.loads(resp.read())


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--public-key", required=True)
    ap.add_argument("--token-file", help="a file holding the bot's token (else MEGLER_REPORT_TOKEN)")
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()
    with open(args.public_key, "rb") as f:
        key = envelope.load_public_key(f.read())
    title, body, parts, s = build(key, dt.datetime.now(dt.timezone.utc).replace(microsecond=0))
    print(f"{title}: {len(parts)} part(s), {s['log']['pt_size']} bytes of ZIP")
    if args.dry_run:
        return 0
    token = open(args.token_file, encoding="utf-8").read().strip() if args.token_file else os.environ.get("MEGLER_REPORT_TOKEN", "")
    if not token:
        sys.exit("no token: --token-file or MEGLER_REPORT_TOKEN")
    issue = post(token, f"/repos/{config.ORG}/{config.INBOX_REPO}/issues", {"title": title, "body": body})
    print("issue", issue["html_url"])
    for p in parts:
        time.sleep(1)
        post(token, f"/repos/{config.ORG}/{config.INBOX_REPO}/issues/{issue['number']}/comments", {"body": p})
    print("posted; watch https://github.com/megler-reports/inbox/actions")
    return 0


if __name__ == "__main__":
    sys.exit(main())
