# megler-reports/logs (private)

Megler's compatibility reports as the worker in `megler-reports/inbox` stored them: decrypted, checked, scrubbed
twice. Only the owner and the worker app have access. The worker only adds commits; nobody force-pushes here.

    logs/<yyyy>/<mm>/<report_id>/report.zip     the log files (scrubbed again by the worker) and report.json
    logs/<yyyy>/<mm>/<report_id>/summary.json   report.json as kept: the report Megler sent, its comment scrubbed
                                                again, no signature (verdict.json says it verified)
    logs/<yyyy>/<mm>/<report_id>/verdict.json   what the worker found: accepted or quarantined, why, notes, the
                                                public header, the device's identity (key:<sha256 of its key> /
                                                sid:<hash> / none)
    ids/<ab>/<report_id>                         the report ids seen (replay), and where each was published
    state/rate/<yyyy-mm-dd>.json                 reports stored per day, per identity (rate limits)
    state/bans.json                              edited by the owner: identities and packages to refuse
    maps/<version>/<arch>.json                   each release's map index (inbox: tools/make-map-index.py)

To ban a device, copy the `identity` from a report's `verdict.json` into `state/bans.json`:

    {"identities": {"key:0123...": "spam, 2026-12-05"}, "packages": {"com.example.fake": "not an app"}}
