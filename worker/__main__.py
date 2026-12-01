"""The worker's commands.

    python -m worker event            in GitHub Actions: handle the event in GITHUB_EVENT_PATH
    python -m worker sweep            in GitHub Actions: every open inbox issue (lost events, parts that never came)
    python -m worker check DIR --key PRIVATE.pem [--trust DIR] [--maps DIR] [--now 2026-12-01T10:00:00Z]
                                      offline: a report made into files (title.txt, body.md, part-1.txt ... part-N.txt)
                                      checked as the worker would; prints the outcome, the site issue and verdict.json
    python -m worker scrub FILE...    a file scrubbed as the worker scrubs it, next to it as FILE.scrubbed

In Actions the environment gives: LOG_PRIVATE_KEY (the project's private key, PEM), INBOX_TOKEN, LOGS_TOKEN, SITE_TOKEN
(installation tokens of the worker app, one per repo), GITHUB_EVENT_NAME, GITHUB_EVENT_PATH, and the run's URL parts.
Nothing this prints holds log content: issue numbers, report ids and outcome codes only.
"""

from __future__ import annotations

import argparse
import datetime as dt
import glob
import hashlib
import json
import os
import re
import sys
import traceback

from . import config, envelope, scrub, tpm
from .backend import GitHub
from .memory import MemoryBackend
from .pipeline import Worker


def _worker_from_env() -> Worker:
    pem = os.environ.get("LOG_PRIVATE_KEY", "")
    if not pem.strip():
        sys.exit("LOG_PRIVATE_KEY is not set")
    key = envelope.load_private_key(pem.encode("ascii"))
    gh = GitHub(os.environ["INBOX_TOKEN"], os.environ["LOGS_TOKEN"], os.environ["SITE_TOKEN"])
    run = None
    if os.environ.get("GITHUB_RUN_ID"):
        run = f"{os.environ.get('GITHUB_SERVER_URL', 'https://github.com')}/{os.environ.get('GITHUB_REPOSITORY')}" \
              f"/actions/runs/{os.environ['GITHUB_RUN_ID']}"
    return Worker(gh, key, run_url=run)


def key_fingerprint(private_key) -> str:
    """SHA-256 of the project public key's SPKI: what tools/make-project-key.py printed, so the owner can see the
    secret holds the right key. Not secret."""
    from cryptography.hazmat.primitives import serialization
    der = private_key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return hashlib.sha256(der).hexdigest()


def cmd_event(make_worker=None, environ=None) -> int:
    environ = os.environ if environ is None else environ
    name = environ.get("GITHUB_EVENT_NAME", "")
    with open(environ["GITHUB_EVENT_PATH"], encoding="utf-8") as f:
        event = json.load(f)
    w = (make_worker or _worker_from_env)()
    if name == "issues" and event.get("action") == "opened":
        w.handle_issue(event["issue"]["number"])
        # Issues whose parts never came go with the next report too, should the scheduled sweep be off.
        w.sweep(config.PARTS_TIMEOUT_S)
        return 0
    if name == "issue_comment" and event.get("action") == "created":
        issue = event["issue"]
        if issue.get("pull_request"):
            return 0
        commenter = event["comment"]["user"]["login"]
        if commenter != config.BOT_LOGIN and issue["user"]["login"] == config.BOT_LOGIN:
            print(f"#{issue['number']}: a comment by someone else, left alone")
            return 0
        m = re.match(r"part ([0-9]+)/([0-9]+)", event["comment"].get("body") or "")
        w.handle_issue(issue["number"], last_part_event=bool(m and m.group(1) == m.group(2)))
        return 0
    if name in ("schedule", "workflow_dispatch"):
        print("project key: " + key_fingerprint(w.private_key))
        errors = [o for o in w.sweep(config.SWEEP_MIN_AGE_S) if o.code == "error"]
        return 1 if errors else 0
    print(f"event {name}/{event.get('action')}: nothing to do")
    return 0


def cmd_sweep() -> int:
    errors = [o for o in _worker_from_env().sweep(config.SWEEP_MIN_AGE_S) if o.code == "error"]
    return 1 if errors else 0


def cmd_check(args) -> int:
    folder = args.dir
    with open(os.path.join(folder, "title.txt"), encoding="utf-8") as f:
        title = f.read().strip()
    with open(os.path.join(folder, "body.md"), encoding="utf-8") as f:
        body = f.read()
    parts = sorted(glob.glob(os.path.join(folder, "part-*.txt")), key=lambda p: int(re.findall(r"[0-9]+", os.path.basename(p))[0]))
    logs = {}
    if args.maps:
        for path in glob.glob(os.path.join(args.maps, "**", "*.json"), recursive=True):
            rel = os.path.relpath(path, args.maps).replace(os.sep, "/")
            logs["maps/" + rel] = open(path, "rb").read()
    now = dt.datetime.strptime(args.now, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=dt.timezone.utc) if args.now \
        else dt.datetime.now(dt.timezone.utc)
    mem = MemoryBackend(logs)
    issue = mem.add_issue(title, body, config.BOT_LOGIN, now)
    for p in parts:
        with open(p, encoding="utf-8") as f:
            mem.add_comment(issue.number, config.BOT_LOGIN, f.read())
    with open(args.key, "rb") as f:
        key = envelope.load_private_key(f.read())
    trust = tpm.Trust.load(args.trust) if args.trust else tpm.Trust.load()
    w = Worker(mem, key, trust=trust, now=lambda: now, sleep=lambda s: None)
    out = w.handle_issue(issue.number)
    if mem.site:
        t, b, labels = mem.site[0]
        print("\n--- the site issue:", t, labels)
        print(b)
        verdicts = [p for p in mem.logs if p.endswith("verdict.json")]
        if verdicts:
            print("\n--- verdict.json:")
            print(mem.logs[verdicts[0]].decode("utf-8"))
    return 0 if out.code in ("accepted", "quarantined") else 1


def main(argv) -> int:
    ap = argparse.ArgumentParser(prog="python -m worker", description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("event")
    sub.add_parser("sweep")
    c = sub.add_parser("check")
    c.add_argument("dir")
    c.add_argument("--key", required=True)
    c.add_argument("--trust")
    c.add_argument("--maps")
    c.add_argument("--now")
    s = sub.add_parser("scrub")
    s.add_argument("files", nargs="+")
    args = ap.parse_args(argv)
    if args.cmd == "event":
        return cmd_event()
    if args.cmd == "sweep":
        return cmd_sweep()
    if args.cmd == "check":
        return cmd_check(args)
    return scrub.main(args.files)


def guarded_main(argv) -> int:
    """main, but a failure says only where it happened and the exception's type: an exception's message may quote
    the data it choked on, and in Actions that must never be log content."""
    try:
        return main(argv)
    except SystemExit:
        raise
    except BaseException as e:  # noqa: B902
        frames = traceback.extract_tb(e.__traceback__)
        where = " <- ".join(f"{os.path.basename(f.filename)}:{f.lineno} {f.name}" for f in reversed(frames[-6:]))
        print(f"error: {type(e).__name__} at {where}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(guarded_main(sys.argv[1:]))
