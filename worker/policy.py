"""What the logs repo remembers between reports: report ids seen (replay), reports per day (rate limits), the ban list.

    ids/<ab>/<report_id>           {"path": "logs/<yyyy>/<mm>/<report_id>", "published": null | "<site issue url>"}
    state/rate/<yyyy-mm-dd>.json   {"total": n, "by": {"<identity>": n, ...}}       (UTC days; stored reports only)
    state/bans.json                {"identities": {"<identity>": "<why>"}, "packages": {"<package>": "<why>"}}
                                   (edited by the owner; identity as the verdict names it: key:<hex>, sid:<hex>, none)
"""

from __future__ import annotations

import datetime as dt
import json
from typing import Optional

from . import config
from .errors import Reject


def id_path(report_id: str) -> str:
    return f"ids/{report_id[:2]}/{report_id}"


def run_path(run_key: str) -> str:
    """The marker of a run already reported: the same logs (to their first lines' times) sent again under a new id."""
    return f"runs/{run_key[:2]}/{run_key}"


def run_key(kind: str, packages, texts) -> str:
    """What makes two reports one run: the kind, the apps, and each log's name and first three lines (Megler's version,
    the package and the start's time), scrubbed as stored. A later copy of the same log (grown since) is the same run."""
    import hashlib
    h = hashlib.sha256()
    h.update((kind + "\n" + ",".join(sorted(packages)) + "\n").encode("utf-8"))
    for name, text in sorted(texts):
        h.update(name.encode("utf-8") + b"\n")
        h.update("\n".join(text.splitlines()[:3]).encode("utf-8") + b"\n\x00")
    return h.hexdigest()


def rate_path(day: dt.date) -> str:
    return f"state/rate/{day.isoformat()}.json"


BANS_PATH = "state/bans.json"


def log_dir(report_id: str, when: dt.datetime) -> str:
    return f"logs/{when:%Y}/{when:%m}/{report_id}"


def load_json(raw: Optional[bytes], default):
    if raw is None:
        return default
    return json.loads(raw.decode("utf-8"))


def check_ban(bans: dict, identity: str, packages) -> None:
    if identity in bans.get("identities", {}):
        raise Reject("banned", "the device key is on the ban list")
    for p in packages:
        if p in bans.get("packages", {}):
            raise Reject("banned", "the package is on the ban list")


def check_global(rate: dict) -> None:
    """Before decrypting: the day's cap over all reports."""
    if rate.get("total", 0) >= config.RATE_GLOBAL:
        raise Reject("global-limit", f"{config.RATE_GLOBAL} reports today already")


def check_rate(rate: dict, identity: str) -> None:
    check_global(rate)
    limit = config.RATE_NONE_BUCKET if identity == "none" else config.RATE_PER_IDENTITY
    if rate.get("by", {}).get(identity, 0) >= limit:
        raise Reject("rate-limit", f"{limit} reports today from this device key already")


def count(rate: dict, identity: str) -> dict:
    by = dict(rate.get("by", {}))
    by[identity] = by.get(identity, 0) + 1
    return {"total": rate.get("total", 0) + 1, "by": by}
