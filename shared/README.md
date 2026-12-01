# shared/: what Megler and the worker agree on

Megler's source copies these files (or reads them at build time); the worker reads them from here. Change them only
together with both sides, and keep both sides' tests green.

| file | what |
|---|---|
| `protocol-v1.md` | the report on the wire: the public header, report.json, canonical JSON, device keys, encryption, ZIP, scrubbing, checks |
| `scrub-rules.json` | the scrubbing rules, in a regex subset Python `re` and C++ `std::regex` (ECMAScript) read alike |
| `scrub-cases.json` | input and expected output both scrubbers must give, built from the shapes of real Megler logs (all values made up) |
| `fixtures/` | TEST-ONLY keys, a scrubbed sample log, two sample reports encrypted with the TEST project key, a map index |
| `READY` | written when this folder was complete for the Megler side to start from |

Every key under `fixtures/keys` is public and for tests only. `tools/make-fixtures.py` remakes the fixtures;
`python -m worker check <folder> --key shared/fixtures/keys/TEST-ONLY-project-key.private.pem --trust
shared/fixtures/trust --maps shared/fixtures/maps` checks a report Megler made, offline.
