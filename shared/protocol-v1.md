# Megler compatibility reports: protocol v1

What Megler sends to `megler-reports/inbox`, byte for byte, and what the worker there does with it. Megler (C++ on
W10M and desktop) and the worker (Python, this repository) both follow this file; the files next to it are the parts
both read: `scrub-rules.json`, `scrub-cases.json` and `fixtures/`.

Words: **MUST** is checked by the worker and a report that breaks it is rejected (deleted, nothing kept).

## 1. The issue

Megler creates one issue in `megler-reports/inbox` with the bot's token, then one comment per part, in order:

    POST https://api.github.com/repos/megler-reports/inbox/issues                {"title": ..., "body": ...}
    POST https://api.github.com/repos/megler-reports/inbox/issues/<n>/comments   {"body": "part 1/N\n<base64>"}
    ...                                                                          {"body": "part N/N\n<base64>"}

Headers: `Authorization: Bearer <token>`, `Accept: application/vnd.github+json`, `X-GitHub-Api-Version: 2022-11-28`,
`User-Agent: Megler/<version>`. Leave about a second between the posts (GitHub's limits on content creation). A post
that fails is retried; if the comments cannot all be posted, the issue times out (15 minutes) and is deleted, and the
report may be sent again **with a new report_id** (never reuse one: a used id is a replay).

- **Title** MUST be exactly `report v1 <report_id>`; `report_id` is 32 lower-case hex digits, random (16 bytes from
  BCryptGenRandom), new for every report.
- **Body** MUST be one fenced block and nothing else: "```json", a line end, the summary (section 2), a line end, "```".
  Send the summary in its canonical form (section 3); the worker parses whatever JSON is there, but canonical JSON is
  what is signed. At most 60000 characters.
- **Comments**: the ciphertext blob (section 5) cut into slices of exactly 44000 bytes (the last one shorter), slice `i`
  of `N` posted as `part i/N`, a line end (`\n`), and the slice in standard base64 (RFC 4648, `+/`, `=` padding; line
  breaks inside are ignored). At most 30 parts (1320000 bytes of ciphertext): an "all logs" report whose ciphertext is
  bigger is refused by Megler in v1, with a clear message. Comments by anyone but the bot are ignored.
- The author of the issue and of the parts MUST be `megler-reports-bot`.

The bot's token is a fine-grained token of `megler-reports-bot`: resource owner `megler-reports`, the `inbox`
repository only, Issues read and write, nothing else. It is put into Megler at build time from the environment
variable **`MEGLER_REPORT_TOKEN`**, or, where that is not set, the untracked file **`build/report-token.txt`** of the
Megler checkout (`/build/` is ignored by git there). It is never committed. A Megler built without one does not offer
sending. Anyone can take the token out of a Megler package: everything below is why that does no harm.

## 2. The summary

A JSON object with exactly these members (no others: an unknown member is rejected).

| member | type | MUST | Megler takes it from |
|---|---|---|---|
| `v` | integer | `1` | |
| `report_id` | string | 32 lower-case hex, = the title's | BCryptGenRandom |
| `kind` | string | `app` or `all` | `app`: one app's log (its page in the library, the crash screen); `all`: Save All Logs |
| `created` | string | `YYYY-MM-DDTHH:MM:SSZ` (UTC, no fractions), within 30 days before and 1 day after the issue | the clock |
| `megler` | object | `{version, arch, build?}` | |
| `megler.version` | string | `N.N.N.N`, = the log's header | `platform::packageVersion()` |
| `megler.arch` | string | `ARM`, `ARM64`, `x64` or `x86`, = the log's header | `platform::architecture()` |
| `megler.build` | string | optional, `[A-Za-z0-9._+-]{0,64}` | e.g. `release` or a commit |
| `os` | object | `{name, version, arch}` | |
| `os.name` | string | = the log's header (`Windows.Mobile`); only `Windows.Mobile` is taken for now | `platform::deviceFamily()` |
| `os.version` | string | `10.0.NNNNN.N`, = the log's header | `platform::osVersion()` |
| `os.arch` | string | `ARM`, `ARM64`, `x64` or `x86` | the OS's processor architecture (GetNativeSystemInfo) |
| `device` | object | `{manufacturer, model, ram_mb, soc?, gpu?}` | |
| `device.manufacturer` | string or null | <= 100 | `EasClientDeviceInformation.SystemManufacturer` |
| `device.model` | string | 1..120; `manufacturer + " " + model` MUST begin the log's `phone:` line | `SystemProductName` |
| `device.ram_mb` | integer | 128..1048576; within 6 % (at least 64 MB) of the log's `... of memory` | `GlobalMemoryStatusEx().ullTotalPhys / 1048576` |
| `device.soc` | string or null | <= 100 | Megler's model table (the log does not say it: shown as Megler's word) |
| `device.gpu` | string or null | <= 100 | the adapter's name as the log's `gfx:` line has it (published only if the log has it) |
| `tier` | string | `T1` `T2` `T3` `T4` `A64` | the spec's device classes: model table, else RAM; `A64` on the ARM64 build of W10M |
| `app` | object (`app`) / array (`all`) | `app`: `{package, name?, version_name?, version_code?}`; `all`: 1..64 different package names | the library |
| `app.package` | string | Android package name, <= 200; MUST be opened in `megler.log` | |
| `app.name` | string or null | <= 100 (published only if the log or `package.txt` has it) | the app's label |
| `app.version_name` | string or null | <= 100 | the APK |
| `app.version_code` | integer or null | >= 0 | the APK |
| `graphics` | string or null | `ANGLE` or `Mesa` | the app's Graphics setting |
| `flags` | array | <= 32 different strings `[a-z0-9][a-z0-9._=:+-]*`, <= 80 each | the app's flags that were on |
| `status` | string | `works` `caveats` `partial` `broken` `external` | what the user chose |
| `comment` | string or null | <= 1000 characters; line ends and tabs allowed, no other control characters; scrubbed (section 7) | what the user wrote |
| `log` | object | `{enc, parts, ct_sha256, pt_size}` | section 5 |
| `log.enc` | string | `rsa3072-oaep-sha256+aes256-gcm` | |
| `log.parts` | integer | 1..30, = the number of part comments | |
| `log.ct_sha256` | string | 64 lower-case hex: SHA-256 of the whole blob | |
| `log.pt_size` | integer | the ZIP's length in bytes, <= 32 MiB | |
| `device_key` | object | section 4 | |
| `sig` | string | base64; present exactly when `device_key.pub` is | section 4 |

Strings MUST NOT hold control characters (other than in `comment`) or lone surrogates. Integers only, no fractions.

## 3. Canonical JSON

The bytes a device key signs are the canonical JSON of the summary **without its `sig` member** (`log.ct_sha256` is in
it, so the signature covers the ciphertext too). Canonical JSON here is RFC 8785 (JCS) for the documents v1 has:

- UTF-8, no BOM, no whitespace outside strings;
- object members sorted by key, comparing the keys' bytes (all keys are ASCII);
- strings: `"` and `\` escaped as `\"` and `\\`; U+0008, U+0009, U+000A, U+000C, U+000D as `\b \t \n \f \r`; the other
  characters below U+0020 as `\u00xx` with lower-case hex; everything else (`/`, U+007F, all non-ASCII) as raw UTF-8;
- integers in decimal, no `+`, no leading zeros, no `-0`, within +-(2^53 - 1); no floating-point numbers at all;
- `true`, `false`, `null`; arrays in their order.

It is what Python's `json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)` gives.
`fixtures/report-app/signed-bytes.json` is the exact bytes for that report.

## 4. Device keys

`device_key.kind` says how sure the worker can be that a report comes from a real phone:

| kind | members | signature | the worker |
|---|---|---|---|
| `hello-attested` | `pub`, `attestation` (may be missing when Windows gave none) | required | attestation verified: **accepted**; missing or not verifiable: **quarantined** |
| `tpm` | `pub`, `attestation` optional | required | the same |
| `system-id` | `id_hash`; `pub` optional | required with `pub` | **quarantined** |
| `none` | nothing else | none | **quarantined** |

- `pub`: base64 of the public key as DER SubjectPublicKeyInfo: RSA of 2048 bits or more, or EC P-256.
  For Windows Hello: `KeyCredential.RetrievePublicKey(CryptographicPublicKeyBlobType::X509SubjectPublicKeyInfo)`.
- `sig`: base64 of the signature over the canonical bytes (section 3). RSA keys: RSASSA-PKCS1-v1_5 with SHA-256, which
  is what `KeyCredential.RequestSignAsync` makes (and NCryptSignHash with BCRYPT_PAD_PKCS1 over a SHA-256 hash). EC keys:
  ECDSA with SHA-256, as r||s (64 bytes, what NCryptSignHash gives) or DER.
- `attestation`: base64 of `u32 LE length || AttestationBuffer || u32 LE length || CertificateChainBuffer`, the two
  buffers of `KeyCredential.GetAttestationAsync()` when its Status is Success, unchanged.
- `id_hash`: 64 lower-case hex, SHA-256 of the bytes of `SystemIdentification.GetSystemIdForPublisher().Id`. The id
  itself never leaves the phone.

What the worker verifies of an attestation, offline (`worker/tpm.py`): the certificate chain's signatures up to a
trusted root (`worker/trust/`: Microsoft's TPM root by certificate file or SHA-256 fingerprint), the certificates'
times, the AIK certificate's EKU 2.23.133.8.3, the attestation's TPMS_ATTEST (TPM_GENERATED, from TPM2_Certify), the
AIK's signature over it, the certified name being that of a TPM2B_PUBLIC in the key blob, that key being `pub`, and its
attributes fixedTPM, fixedParent and sensitiveDataOrigin. Not verified: revocation (no CRL/OCSP offline), PCRs, and
freshness of the attestation (the report's own signature by the attested key is what ties the two). The layout of the
two buffers is taken from [MS-WCCE] 2.2.2.5 (keyAttestation, 'KADS', and the KeyAttestationStatement around it) and
has not been seen from a W10M phone yet: a buffer the worker cannot read quarantines the report, it never rejects it.
**Megler: please capture one real pair from a phone into `fixtures/` (they hold no personal data).**

Quarantined reports are stored and published like the others, labelled `quarantine`, with their comment withheld; the
owner decides. Rate limits and bans go by the device's **identity**: `key:` + SHA-256 of the SPKI DER, or `sid:` +
`id_hash`, or `none` (all reports without a key together).

## 5. Encryption

    blob = u16 big-endian length of the wrapped key (= 384)
        || wrapped key  (RSA-OAEP of the 32-byte AES key: SHA-256, MGF1 with SHA-256, empty label; RSA-3072 project key)
        || nonce        (12 random bytes)
        || AES-256-GCM ciphertext of the ZIP (no associated data)
        || tag          (16 bytes)

`log.ct_sha256` is SHA-256 of the whole blob. With Windows CNG: import the project key with `BCryptImportKeyPair`
(`BCRYPT_RSAPUBLIC_BLOB`: `fixtures/keys/TEST-ONLY-project-key.public.bcrypt.b64` is the TEST key in that form;
`tools/make-project-key.py` writes the real one so too), wrap with `BCryptEncrypt(..., BCRYPT_PAD_OAEP)` and
`BCRYPT_OAEP_PADDING_INFO { BCRYPT_SHA256_ALGORITHM, NULL, 0 }` (CNG's MGF1 uses the same hash); encrypt with an AES
key handle in `BCRYPT_CHAIN_MODE_GCM` and `BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO` (nonce 12 bytes, tag 16 bytes,
no auth data). A fresh AES key and nonce from BCryptGenRandom for every report.

The project's key pair is made by the owner (`tools/make-project-key.py`); its public key goes into Megler's source,
its private key into the `inbox` Actions secret `LOG_PRIVATE_KEY`, and nowhere else.

## 6. The ZIP

The plaintext is a ZIP (stored or deflate; no encryption, no ZIP64), holding the scrubbed log files and `manifest.json`:

    {"v": 1, "report_id": "<the summary's>", "files": [{"name": "megler.log", "size": 12345, "sha256": "<hex>"}, ...]}

listing every other file of the ZIP exactly once, with its length and SHA-256 (of the bytes as zipped, i.e. scrubbed).

- Names: `[A-Za-z0-9][A-Za-z0-9._-]*` ending `.log` or `.txt`, with at most one folder (`Folder/name.log`); no `..`,
  no backslashes, no absolute paths. Folder entries are ignored.
- `kind: app`: no folders; `megler.log` (the app package's log) MUST be there; `megler.prev.log`, `megler.prev2.log`,
  `megler-boot.txt`, `package.txt` and other `.log`/`.txt` files of that package may be; at most 16 files.
- `kind: all`: what Save All Logs gathers: `summary.txt` and a folder per package (`Megler/`,
  `MeglerApp.<package>.<hash>/`) with its files; at most 400 files. Each package in `app` MUST have its folder (or a
  log that opens it).
- At most 16 MiB a file and 48 MiB in all, unpacked; the ZIP at most 32 MiB (the 30 parts make it less anyway).
- Files are UTF-8 text (a few bytes that are not are tolerated).

## 7. Scrubbing

Megler scrubs every file it puts in the ZIP, and the comment, with `scrub-rules.json`; the worker does it again with
the same rules (a value it still finds is counted in the verdict: a sign Megler's scrubber missed something). The rules
file says the algorithm exactly (its `syntax` and `echo` members); in short:

1. each line on its own (split at `\n`, a final `\r` set aside), the rules in order; each rule's `pattern` has three
   groups, before / value / after, and the value becomes `[removed:<kind>]` unless `only`, `keep` or `always_keep`
   says otherwise; matches left to right without overlap;
2. then the **echo** pass over the whole file: a value removed in step 1 (of the listed kinds, 6 bytes or more) is
   removed wherever else it appears, unless letters or digits touch it;
3. a line `protect` matches (Megler's header line and its `phone: ... of memory` line) is left as it is by both
   passes: the worker checks those against the summary, and they hold nothing personal.

The regex subset is one Python `re` (with `re.ASCII`) and C++ `std::regex` (ECMAScript) read alike: no lookaround, no
backreferences, no `\s \d \w`, no `.`, bounded counts only on ASCII classes, ASCII patterns. `scrub-cases.json` is the
test both sides must pass: each case's `in`, scrubbed as one file, gives its `out`, and `out` scrubbed again is `out`.

## 8. What the worker checks, and its answers

Megler gets no answer in the inbox (the issue is deleted either way); the site's issue and later the table are the
answer. The worker, in this order:

| step | rejected as (the code in the Action's log) |
|---|---|
| author, title, body | `author`, `title`, `body`, `json` |
| the summary's members (section 2) | `schema`, `report-id`, `created` |
| the parts (wait up to 15 minutes) | `parts-format`, `parts-conflict`, `parts-missing` |
| SHA-256 of the blob | `ct-hash` |
| the device key's signature | `key`, `signature` |
| ban list, replay, rate limits | `banned`, `replay`, `rate-limit` (20 a day per identity, 50 for `none` together), `global-limit` (300 a day) |
| decryption | `envelope`, `decrypt` |
| the ZIP and its manifest (section 6) | `zip`, `manifest`, `not-text` |
| the log is Megler's (below) | `log-header`, `family`, `version`, `device`, `app-lines`, `timestamps`, `crash-offset` |

The log checks: in `megler.log` (and every `megler.prev*.log`), a header line within the first 20,
`HH:MM:SS.mmm I shell: Megler for Windows 10 Mobile <version> (<arch>, <family> <os version>)`, equal to the summary's;
the `phone:` line (`<manufacturer> <model>[ (<sku>)], <n> GB of memory, ...`) within the first 400 lines, equal to
the summary's device and RAM; for `app`, the line `app package: opening <package>` (or `this is <package>'s own
package`, or `session: starting <apk> (<package>`); times that only go back across midnight or a suspension; and every
`Megler.exe+0x...` / `megler-core.so+0x...` inside that release's module, by the map index (worker/maps.py): an offset
the log names as a pc or return address (`in`, `called from`, `pc`, `lr`, `at <address> (`) inside the code, any other
inside the image. A release without a map index in `logs/maps/` gets a note instead.

## 9. Fixtures (TEST ONLY: every key in `fixtures/keys` is public)

- `keys/TEST-ONLY-project-key.{private,public}.pem`, `.public.bcrypt.b64`: the TEST project key pair (RSA-3072).
- `keys/TEST-ONLY-device-key.private.pem`: an RSA-2048 key playing the Windows Hello key; `TEST-ONLY-aik.private.pem`
  and `TEST-ONLY-attestation-root.private.pem` with `trust/TEST-ONLY-attestation-root.pem` play the TPM's AIK and
  Microsoft's root.
- `sample-log/`: a made-up, already scrubbed Megler log of an app that crashes.
- `report-app/`: a `kind: app`, `hello-attested` report as Megler posts it: `title.txt`, `body.md`, `part-1.txt`;
  `summary.json` (readable), `signed-bytes.json` (the canonical bytes signed), `plaintext.zip` (what was encrypted),
  `known-answers.json` (the AES key and nonce used, and SHA-256 of the GCM output: AES-GCM is deterministic, so
  Megler's BCrypt code can be checked byte for byte against it).
- `report-all/`: a `kind: all` report without a device key, in 3 parts.
- `maps/0.1.0.844/arm.json`: the map index of 0.1.0.844 ARM.

Checking Megler's side: write its report as `title.txt`, `body.md`, `part-<i>.txt` into a folder, encrypted to the
TEST key, then

    python -m worker check <folder> --key shared/fixtures/keys/TEST-ONLY-project-key.private.pem \
        --trust shared/fixtures/trust --maps shared/fixtures/maps

prints `accepted` or `quarantined` with the issue the owner would get, or `rejected:<code>` with why.

## 10. What the worker publishes (for the site's approve tool)

An issue in `megler-reports/megler-reports.github.io`, labelled `report` (and `quarantine`), titled
`report: <package | all logs (N apps)>, <status>, <model> (<tier>), Megler <version>`, holding a table for people and
exactly one ```json block: the summary without `sig`, with `device_key` cut to `{kind}`, strings the log did not show
set to null (`app.name`, `device.gpu`, `device.soc`, `graphics`), `comment` null while quarantined, plus a `worker`
member: `{verdict, quarantine[], notes[], attested, log, run}`. The log stays in the private `megler-reports/logs`
under `logs/<yyyy>/<mm>/<report_id>/` (`report.zip`, `summary.json`, `verdict.json`).
