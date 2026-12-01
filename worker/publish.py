"""The issue the owner reads in megler-reports.github.io: the verified report (no log), the verdicts, a link to the log
in the private logs repo, and one ```json block the site's approve tool reads (schemas/report-summary.schema.json
there). This is the first place anything about the phone, the app or the comment becomes public, and only once the
worker has checked it against the log.

Everything the sender wrote is shown as code (`...` or a ```text block), so it can mention no one, link nothing and
show no picture; the comment is withheld while a report is quarantined."""

from __future__ import annotations

import json

from . import config

GH = "https://github.com"


def _code(value) -> str:
    s = str(value).replace("`", "'").replace("|", "/").replace("\n", " ").replace("\r", " ")
    return f"`{s}`" if s else "-"


def _json_block(doc: dict) -> str:
    text = json.dumps(doc, indent=2, ensure_ascii=True, sort_keys=False)
    # A backtick can never end the block: JSON may say it as `.
    return "```json\n" + text.replace("`", "\\u0060") + "\n```"


def public_summary(summary: dict, header: dict, unverified: set, quarantined: bool) -> dict:
    """The verified report as the site may keep it: no signature, no key material, no files list, unverified strings
    and (in quarantine) the comment taken out; the public header's log (enc, parts, ct_sha256) added."""
    out = {k: v for k, v in summary.items() if k not in ("sig", "device_key", "files")}
    if header.get("log"):
        out["log"] = dict(header["log"])
    out["device_key"] = {"kind": summary["device_key"]["kind"]}
    out["device"] = dict(summary["device"])
    for f in ("device.gpu", "device.soc"):
        if f in unverified:
            out["device"][f.split(".")[1]] = None
    if summary["kind"] == "app":
        out["app"] = dict(summary["app"])
        if "app.name" in unverified:
            out["app"]["name"] = None
    if "graphics" in unverified:
        out["graphics"] = None
    if quarantined:
        out["comment"] = None
    return out


def title(summary: dict) -> str:
    what = summary["app"]["package"] if summary["kind"] == "app" else f"all logs ({len(summary['app'])} apps)"
    d = summary["device"]
    status = "" if summary["kind"] == "all" else f"{summary['status']}, "
    t = f"report: {what}, {status}{d['model']} ({summary['tier']}), Megler {summary['megler']['version']}"
    return t.replace("@", "(at)")[:250]


def body(summary: dict, header: dict, verdict: dict, log_path: str, files: int, size: int, unverified: set) -> str:
    quarantined = verdict["verdict"] == "quarantined"
    s, d, m, o = summary, summary["device"], summary["megler"], summary["os"]
    if s["kind"] == "app":
        a = s["app"]
        name = None if "app.name" in unverified else a.get("name")
        app = " ".join(_code(x) for x in (a["package"], name, a.get("version_name")) if x)
        if a.get("version_code") is not None:
            app += f" ({a['version_code']})"
    else:
        app = ", ".join(_code(p) for p in s["app"])
    phone = f"{_code(((d.get('manufacturer') or '') + ' ' + d['model']).strip())} ({s['tier']}), {d['ram_mb']} MB"
    for f in ("soc", "gpu"):
        if d.get(f) and f"device.{f}" not in unverified:
            phone += ", " + _code(d[f])
    key = verdict["device_key"]
    key_line = key["kind"] + (": attested" if key["attested"] else "")
    reasons = "; ".join(verdict["quarantine"]) if quarantined else ""
    rows = [
        ("App", app),
        ("Status", _code(s["status"])),
        ("Phone", phone),
        ("Windows", f"{_code(o['name'])} {_code(o['version'])} {o['arch']}"),
        ("Megler", f"{_code(m['version'])} {m['arch']}"),
        ("Graphics", s.get("graphics") if s.get("graphics") and "graphics" not in unverified else "-"),
        ("Flags", " ".join(_code(f) for f in s.get("flags", [])) or "-"),
        ("Device key", key_line),
        ("Verdict", verdict["verdict"] + (f" ({_code(reasons)})" if reasons else "")),
        ("Log", f"[{log_path}]({GH}/{config.ORG}/{config.LOGS_REPO}/tree/{config.LOGS_BRANCH}/{log_path}) "
                f"(private), {files} files, {max(1, size // 1024)} KB"),
        ("Scrubbed again", f"{verdict['rescrubbed']} more values removed by the worker" if verdict["rescrubbed"]
                           else "nothing more to remove"),
        ("Report", _code(s["report_id"]) + f", made {s['created']}"),
    ]
    if verdict["notes"]:
        rows.append(("Notes", "; ".join(verdict["notes"])))
    lines = ["A report sent from Megler, checked by the worker in megler-reports/inbox. "
             "Label it `approved` to add it to the table, or `rejected`.", "", "| | |", "|---|---|"]
    lines += [f"| {k} | {v} |" for k, v in rows]
    lines.append("")
    comment = s.get("comment")
    if quarantined and comment:
        lines.append("The sender's comment is withheld while the report is quarantined; it is in the log's folder.")
    elif comment:
        lines += ["The sender's comment:", "", "```text", comment.replace("`", "'"), "```"]
    else:
        lines.append("No comment.")
    pub = public_summary(s, header, unverified, quarantined)
    pub["worker"] = {"verdict": verdict["verdict"], "quarantine": verdict["quarantine"], "notes": verdict["notes"],
                     "attested": key["attested"], "log": log_path, "run": verdict.get("run")}
    lines += ["", _json_block(pub)]
    return "\n".join(lines)
