# Setting it up (for the owner)

Everything here is done by the owner, in this order, once. Nothing in this repository has touched GitHub yet: no
repository has been pushed, no app, token, secret or setting made. Where a step says "as the bot", sign in as
`megler-reports-bot` in a private browser window.

Names used: the organization `megler-reports`; its repositories `inbox` (public), `logs` (private),
`megler-reports.github.io` (public, "the site"); the bot account `megler-reports-bot`; the app `megler-reports-worker`.

## 1. The organization

Organization settings (https://github.com/organizations/megler-reports/settings):

1. **Member privileges** (`/settings/member_privileges`):
   - Base permissions: **No permission** (members see only what they are given; the bot gets `inbox` alone).
   - Repository creation: none ticked. Repository forking: off. Pages creation: as the site needs.
   - **Issue deletion**: "Allow repository administrators to delete issues for this organization" -- on (done already).
2. **Personal access tokens** (`/settings/personal-access-tokens`):
   - Fine-grained tokens: **Allow access via fine-grained personal access tokens**.
   - Require administrator approval: **on** (each new bot token then waits for your OK, step 10).
   - Maximum lifetime: 366 days or less.
   - Personal access tokens (classic): **Restrict access via personal access tokens (classic)** (a classic token of the
     bot could post anywhere on GitHub; only fine-grained ones are used).

## 2. The bot account in the organization

A fine-grained token can be used for an organization's repository only by a **member** of the organization: GitHub
does not let outside collaborators use fine-grained tokens (only classic ones, which reach every public repository on
GitHub). So, unlike "the only collaborator (Read)" in the first plan:

1. Invite `megler-reports-bot` to the organization as a **Member** (People, Invite member); accept as the bot.
2. `inbox`, Settings, Collaborators and teams, Add people: `megler-reports-bot`, role **Read**. (Read may open
   issues and comment; nothing more.) No other repository gives the bot anything (base permission: none).
3. As the bot: turn on two-factor authentication; Settings, Notifications: e-mail off for everything.

## 3. The repositories' settings

**inbox** (`https://github.com/megler-reports/inbox/settings`):
- General, Features: Issues on; Wikis, Discussions, Projects off (Pull requests off where GitHub offers it).
- Moderation options, **Interaction limits**: "Limit to repository collaborators", for **6 months** (the longest
  GitHub allows: put a reminder to renew it). Spam from others is deleted by the worker anyway; this keeps it out.
- Actions, General:
  - Actions permissions: "Allow megler-reports, and select non-megler-reports, actions and reusable workflows", with
    "Allow actions created by GitHub" ticked and nothing else (the worker uses `actions/checkout` and
    `actions/create-github-app-token` only). If shown, tick "Require actions to be pinned to a full-length commit SHA".
  - Workflow permissions: **Read repository contents and packages permissions**; "Allow GitHub Actions to create and
    approve pull requests" off.
  - **Artifact and log retention: 7 days.**
- Rules, Rulesets: a ruleset on `main` blocking force pushes and deletion (optional, recommended).
- Watch (top of the repository page): **Ignore**, so no issue here ever mails you.

**logs**: private; only you (and the app). Rules: a ruleset on `main` blocking force pushes and deletion. Do not
require pull requests there: the worker commits straight to `main`.

**the site**: create the labels `report`, `quarantine`, `approved`, `rejected` (Issues, Labels). The site's own
README says the rest of its setup.

## 4. The worker app

Organization settings, Developer settings, **GitHub Apps**, New GitHub App
(https://github.com/organizations/megler-reports/settings/apps/new):

| field | value |
|---|---|
| GitHub App name | `megler-reports-worker` (any free name) |
| Homepage URL | `https://megler-reports.github.io/` |
| Callback URL, Setup URL | empty; "Request user authorization (OAuth) during installation" off; Device Flow off |
| Webhook | **Active: off** (the worker is started by Actions, not by the app's webhook) |
| Repository permissions | **Administration: Read and write**, **Contents: Read and write**, **Issues: Read and write**, Metadata: Read-only (forced); everything else No access |
| Organization and account permissions | none |
| Subscribe to events | none |
| Where can this GitHub App be installed | **Only on this account** |

Create it, then on its page:
1. Note the **App ID** (a number, "About" at the top).
2. Private keys: **Generate a private key**; a `.pem` file downloads.
3. Install App: `megler-reports`, **Only select repositories**: `inbox`, `logs`, `megler-reports.github.io`. Install.

What it needs where (an app's permissions are the same on every repository it is installed on; the worker narrows
each token to one repository and only the permission that repository needs, in `.github/workflows/worker.yml`):

| repository | the worker does | token permission |
|---|---|---|
| inbox | reads issues and comments, deletes issues | Issues: write, **Administration: write** |
| logs | reads state and map indexes, commits reports | Contents: write |
| the site | opens the owner's report issues with labels | Issues: write |
| the site (its own workflow) | writes `data/runs/...` on approval | Contents: write (the site's README) |

### Deleting issues: which permission

Issues are deleted with GraphQL's `deleteIssue` (REST has no endpoint for it). GitHub lets only a repository's
**admins** delete issues, and in an organization only once the owner allows it (Issue deletion, step 1 -- done). The
organization setting alone is not enough: the deleter must still be an admin. `GITHUB_TOKEN` never is (its ceiling is
write: "Viewer not authorized to delete"), and `Issues: write` alone does not make an app one. For a GitHub App the
admin level of a repository is the **Administration** permission, so the app needs **Administration: Read and write**,
and the inbox token is made with `permission-administration: write`. This could not be tried against GitHub before
setup: the first run (section 9) shows it. If deleting is refused, the worker's log says `deleteIssue refused (...;
viewerCanDelete=False)`; then check that the app has Administration: Read and write, that you accepted the new
permission on the installation (Organization settings, GitHub Apps, Configure, "Review request"), and that Issue
deletion is on.

Administration: write would let the app's key change `inbox`'s and `logs`' settings too (and delete them). The key is
only in the secrets of `inbox` and the site. To narrow it, a second app with only Administration and Issues installed
on `inbox` alone could make the deletion token; say so and the workflow gets a fourth secret pair.

## 5. Secrets

`inbox`, Settings, Secrets and variables, Actions, New repository secret:

| name | value |
|---|---|
| `WORKER_APP_ID` | the App ID (the number) |
| `WORKER_APP_KEY` | the whole text of the app's `.pem` (from `-----BEGIN RSA PRIVATE KEY-----` to the `END` line) |
| `LOG_PRIVATE_KEY` | the project's private key (section 6) |

The site's repository: `WORKER_APP_ID` and `WORKER_APP_KEY` the same (its approval workflow uses them).
Then delete the app's `.pem` from Downloads (a new one can be generated on the app's page at any time; delete the old
one there when you do).

## 6. The project's key pair

On your PC, in a clone of this repository (Python with `cryptography`: `pip install cryptography`):

    python tools/make-project-key.py --out C:\Users\<you>\Desktop\megler-project-key

It prints the steps: the private key into `LOG_PRIVATE_KEY` (Notepad, copy, paste; or
`gh secret set LOG_PRIVATE_KEY --repo megler-reports/inbox < ...private.pem`), then deleting the file. The two public
files (`.public.pem`, `.public.bcrypt.b64`) go to Megler's source -- hand them to the lead. Keep no copy of the private
key: the worker stores every report decrypted, so a lost key costs only a new pair and a new Megler build.

## 7. The repositories' first contents

- `inbox`: this repository, pushed to `main` (the lead pushes it once you say yes).
- `logs`: the files of `templates/logs/` (README.md, .gitattributes, state/bans.json, maps/.gitkeep), committed to
  `main`. Then each release's map index: `python tools/make-map-index.py --map <husk-w10m>\build\maps\Megler_<version>.map`
  and commit `maps/<version>/<arch>.json` there. (build-appx keeps one map per version, the last architecture built:
  make the index right after building the architecture you mean, the phones' `arm` first.)

## 8. The bot's token, for each Megler release

As the bot, Settings, Developer settings, Personal access tokens, **Fine-grained tokens**, Generate new token
(https://github.com/settings/personal-access-tokens/new):

| field | value |
|---|---|
| Token name | `megler-<version>` (e.g. `megler-0.1.0.850`) |
| Resource owner | **megler-reports** |
| Expiration | about four months (releases a user may not have updated from yet keep sending until then) |
| Repository access | **Only select repositories: inbox** |
| Repository permissions | **Issues: Read and write** (Metadata: Read-only comes with it); nothing else |

Generate, then as yourself approve it (Organization settings, Personal access tokens, Pending requests). Copy the token
(`github_pat_...`) to the build PC, never to a chat, an issue or a commit:

- either `<husk-w10m>\build\report-token.txt` (one line; `/build/` is ignored by git there),
- or the environment variable of the build shell: PowerShell `$env:MEGLER_REPORT_TOKEN = '<token>'`.

Every release gets a new token the same way (replace the file's line). At the bot's token page, delete tokens that have
expired. If one is abused (a flood that the rate limits do not stop), delete it at once: that release can no longer
send reports, the next build can.

## 9. First run

1. Actions, worker, **Run workflow** (on `main`): the log says `project key: <fingerprint>`; it must be the one
   `make-project-key.py` printed. No error means the app's tokens could be made.
2. Send a test report (as the bot's token, with the project's PUBLIC key):

       python tools/send-test-report.py --public-key <...>\megler-project-key.public.pem --token-file <husk-w10m>\build\report-token.txt

   Within a minute or two: the run in Actions says `#<n> <id>: quarantined (2 files)`; `logs` has a commit
   `Report <id>` (and `... published`); the site has an issue labelled `report` and `quarantine`; the inbox issue is
   gone. If it is still there and the log says `deleteIssue refused`, see "Deleting issues" (section 4).
3. Label that test issue on the site `rejected`.

## 10. Reading a report, approving it

Site, Issues, label `report` (https://github.com/megler-reports/megler-reports.github.io/issues?q=label%3Areport):

- The table: app, status, phone (class), Windows, Megler, graphics, flags, the device key (`attested` or not), the
  verdict, notes (strings the log did not show are left out), how much the worker's own scrub still removed.
- **Log**: the link opens the report's folder in the private `logs` repository: `report.zip` (download, open
  `megler.log`), `summary.json`, `verdict.json`.
- `quarantine`: no TPM-attested key; the comment is withheld (it is in `summary.json`). Look at the log before
  approving.
- Label **`approved`**: the site's workflow turns it into `data/runs/<yyyy>/<report_id>.json` and rebuilds the table.
  Label **`rejected`** otherwise.
- Spam that got through: copy `device_key.identity` from `verdict.json` into `logs/state/bans.json` (`identities`),
  or a package into `packages`; commit.

## 11. Now and then

- Every 6 months: renew the inbox's interaction limit.
- Every release: a new bot token (section 8), the release's map index (section 7).
- GitHub turns off scheduled workflows in a public repository after 60 days without commits: the quarter-hourly sweep
  then stops. Reports still run on their own events, and each new report's run also deletes issues whose parts never
  came; but enable the schedule again (Actions shows a banner) or push any commit.
- Updating a pinned action: take the new release's full commit SHA from its releases page and put it with the tag in
  the comment, in both workflows.
