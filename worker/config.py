"""The worker's settings: names, limits and timeouts. Changing one here changes the worker; protocol-v1.md says which of
them Megler has to agree with (the PROTOCOL ones)."""

# --- where things are (GitHub) ---
ORG = "megler-reports"
INBOX_REPO = "inbox"
LOGS_REPO = "logs"
SITE_REPO = "megler-reports.github.io"
BOT_LOGIN = "megler-reports-bot"          # the only account whose issues and comments in inbox count
LOGS_BRANCH = "main"
SITE_LABEL = "report"                       # every published report
SITE_LABEL_APPROVED = "approved"            # a report of one app with a key Windows attested: the site's approve job adds its run
SITE_LABEL_QUARANTINE = "quarantine"        # a report whose device key is not attested

# --- PROTOCOL: what Megler sends (protocol-v1.md) ---
PROTOCOL_VERSION = 1
ENC = "rsa3072-oaep-sha256+aes256-gcm"
RSA_BITS = 3072
WRAPPED_KEY_LEN = RSA_BITS // 8             # 384
SLICE_BYTES = 44000                          # ciphertext bytes per part comment (base64: 58668 characters)
MAX_PARTS = 30
MAX_COMMENT_CHARS = 60000
MAX_BODY_CHARS = 60000
MAX_PLAINTEXT = 32 * 1024 * 1024             # the zip
MAX_FILE = 16 * 1024 * 1024                  # one file in the zip, uncompressed
MAX_TOTAL = 48 * 1024 * 1024                 # all files in the zip, uncompressed
MAX_FILES_APP = 16
MAX_FILES_ALL = 400
MAX_ALL_PACKAGES = 64
COMMENT_MAX = 1000
ACCEPTED_FAMILIES = ("Windows.Mobile",)     # the table is for phones only for now (spec 2026-12-01)

# --- timing ---
PARTS_TIMEOUT_S = 15 * 60                    # an issue whose parts are not all in by then is deleted
CREATED_FUTURE_S = 24 * 3600                 # summary.created may be this far after the issue (clocks)
CREATED_PAST_S = 30 * 24 * 3600              # ... and this far before it (a report kept until sending)
LAST_PART_RETRY_S = (2, 4, 8)                # waits for the API to list a just-posted last part
SWEEP_MIN_AGE_S = 5 * 60                     # the sweep leaves younger issues to their own events
ERROR_GIVE_UP_S = 6 * 3600                   # an issue the worker keeps failing on (not a rejection) goes after this

# --- limits per UTC day, counted over stored reports ---
RATE_PER_IDENTITY = 20
RATE_NONE_BUCKET = 50                        # all reports with device_key none together
RATE_GLOBAL = 300

# --- log checks ---
RAM_TOLERANCE = 0.06                         # summary.device.ram_mb against the log's "of memory", relative
RAM_TOLERANCE_MB = 64
TIME_BACKWARDS_S = 5                         # threads may log a little out of order
MIDNIGHT_FROM_S = 22 * 3600                  # a wrap of the clock goes from after this ...
MIDNIGHT_TO_S = 2 * 3600                     # ... to before this
MIN_TIMESTAMPED_SHARE = 0.3                  # Java stack traces are lines without a time
MIN_LOG_LINES = 5
MAX_DAY_WRAPS = 31
