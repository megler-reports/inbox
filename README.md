# megler-reports/inbox

Where Megler's compatibility reports arrive, and the GitHub Actions worker that takes them out again.

Megler (an Android layer for Windows 10 Mobile) sends a report as an issue here, anonymously, through a bot account:
a public header in the issue's body that only routes it (report id, kind, time, Megler's version, the ciphertext's
hash), and the report itself with the app's log, encrypted, in comments. Within a minute the worker checks it, decrypts
it, makes sure the log is a real Megler log of what the report says, scrubs it once more, stores it in the
private repository `megler-reports/logs`, opens an issue for the owner in `megler-reports/megler-reports.github.io`
and deletes the issue here. This repository stays empty of issues; spam is deleted at once, shown nowhere, mails no one.

```
Megler ──(bot token)──> inbox issue: public header + part 1..N (report.json + logs, RSA-3072 + AES-256-GCM)
                              │  worker.yml (issues opened, comments created, a sweep every 15 minutes)
                              ▼
          author, header's shape, parts, SHA-256, replay, decrypt, ZIP + report.json, device key
          signature/attestation, bans, rate limits, is it Megler's log (header, device, app, times, crash
          offsets), scrub again
                              │
          ┌───────────────────┼──────────────────────────────┐
          ▼                   ▼                              ▼
   logs (private):     megler-reports.github.io:       the inbox issue
   the log, report,    an issue labelled `report`      is deleted
   verdict             (no log) for the owner
                       to label `approved`
```

The owner's setup, step by step: **[SETUP.md](SETUP.md)**. The wire format: **[shared/protocol-v1.md](shared/protocol-v1.md)**.

## What is here

| path | what |
|---|---|
| `shared/` | what Megler and the worker share: the protocol, the scrubbing rules and their test cases, TEST fixtures |
| `worker/` | the worker, Python 3.10+, the standard library and `cryptography` only |
| `worker/trust/` | roots for Windows Hello's attestation chains (Microsoft's TPM root by fingerprint) |
| `tools/make-project-key.py` | the owner makes the project's key pair with it, once, on his PC |
| `tools/make-map-index.py` | a release's map index for `logs/maps/` from Megler's linker map |
| `tools/send-test-report.py` | the owner sends one test report after setup, to see the whole way work |
| `tools/make-fixtures.py` | remakes `shared/fixtures` |
| `templates/logs/` | the first files of the `logs` repository |
| `tests/` | `python -m unittest discover -s tests -t .` (or `python -m pytest`) |
| `.github/workflows/worker.yml` | the worker; `tests.yml` runs the tests on every push |

## Running it locally

    pip install cryptography
    python -m unittest discover -s tests -t .
    python -m worker check shared/fixtures/report-app --key shared/fixtures/keys/TEST-ONLY-project-key.private.pem \
        --trust shared/fixtures/trust --maps shared/fixtures/maps
    python -m worker scrub some.log                  # writes some.log.scrubbed

## How sure the worker is

- **The sender**: only the bot's issues and comments count. The bot's token is in every Megler package, so anyone can
  post as the bot; nothing below trusts that.
- **The log**: it decrypts only with the project's private key (the `LOG_PRIVATE_KEY` secret), its ZIP's
  report.json names the report and lists the files, and the log must look like Megler's own in every way the worker
  can check against the report
  and against Megler's linker map of that release. A forged log has to be a careful forgery of a real one.
- **The device**: a report signed by a Windows Hello key whose TPM attestation verifies (Microsoft's AIK certificate
  chain) is `accepted`; any other is `quarantined`: stored and shown to the owner, labelled `quarantine`, its comment
  withheld. Bans and the rate limits (20 reports a day per device, 50 a day for all reports without a key, 300 a day
  in all) go by the device key.
- **Privacy**: Megler scrubs the logs and the comment before sending (shared/scrub-rules.json); the worker scrubs again
  and counts what it still found. **Everything posted to a public issue is public for good even after the issue is
  deleted** (GitHub's event stream is archived by third parties, e.g. GH Archive), so the issue holds only the public
  header: report id, kind, time, Megler's version and architecture, the parts count and the ciphertext's SHA-256. The
  phone, the app, the status, the comment and the device key travel encrypted, and become public only on the site,
  once the worker has checked them against the log (shared/protocol-v1.md, section 1).
- **The Action's log** shows one line per issue: its number, the report id and an outcome code. Never log content.
  Retention: 7 days (set in the repository, SETUP.md).

## Outcomes in the Action's log

`accepted`, `quarantined`, `waiting` (parts still coming), `gone` (deleted already), or `rejected:<code>`; the codes
are listed in shared/protocol-v1.md, section 8.
