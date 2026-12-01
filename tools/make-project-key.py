#!/usr/bin/env python3
"""Makes the project's real key pair for Megler's reports. FOR THE OWNER, on his own PC, once.

    python tools/make-project-key.py [--out FOLDER]

Writes into FOLDER (default: megler-project-key, made next to where you run it; it must not exist yet):
    megler-project-key.private.pem      the private key: it goes into the inbox secret LOG_PRIVATE_KEY, then is deleted
    megler-project-key.public.pem       the public key for Megler's source (SubjectPublicKeyInfo, PEM)
    megler-project-key.public.bcrypt.b64  the same public key as Windows CNG imports it (BCRYPT_RSAPUBLIC_BLOB, base64)
and prints the steps. Needs Python 3.9+ with the package cryptography (pip install cryptography).
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import rsa  # noqa: E402

from worker import envelope  # noqa: E402

STEPS = """
Done. The key pair is in {out}
The public key's SHA-256 fingerprint (SPKI): {fp}

Now, in this order:

1. The PRIVATE key into the inbox repository's secret (nowhere else):
   - open https://github.com/megler-reports/inbox/settings/secrets/actions
   - "New repository secret", Name: LOG_PRIVATE_KEY
   - Secret: the whole text of {private} -- from "-----BEGIN PRIVATE KEY-----" to "-----END PRIVATE KEY-----"
     (open it in Notepad, Ctrl+A, Ctrl+C, paste), then "Add secret".
   Or with the GitHub CLI, signed in as you:
       gh secret set LOG_PRIVATE_KEY --repo megler-reports/inbox < "{private}"

2. Check it: run the worker by hand (https://github.com/megler-reports/inbox/actions/workflows/worker.yml,
   "Run workflow"); its log says "project key: {fp}". The same fingerprint means the secret is right.

3. Delete the private key file from this PC:
       PowerShell:  Remove-Item -LiteralPath "{private}"
   then empty the Recycle Bin if it went there. Keep no copy: the worker stores every report already decrypted,
   so a lost key only means making a new pair and a new Megler build -- no stored report is lost with it.

4. Give the PUBLIC files to Megler's build (the lead puts them into Megler's source):
       {public}
       {bcrypt}
   They are not secret. Megler encrypts every report's log to this key; only the inbox worker can read them.
"""


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--out", default="megler-project-key")
    args = ap.parse_args()
    out = os.path.abspath(args.out)
    if os.path.exists(out):
        sys.exit(f"{out} exists already: choose another --out, so no key is overwritten")
    os.makedirs(out)

    key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    pub = key.public_key()
    # A round trip through the envelope Megler and the worker use, before anything leaves this script.
    if envelope.decrypt(envelope.encrypt(b"self-test", pub), key) != b"self-test":
        sys.exit("the new key failed its self-test")

    private = os.path.join(out, "megler-project-key.private.pem")
    public = os.path.join(out, "megler-project-key.public.pem")
    bcrypt = os.path.join(out, "megler-project-key.public.bcrypt.b64")
    with open(private, "wb") as f:
        f.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                  serialization.NoEncryption()))
    with open(public, "wb") as f:
        f.write(pub.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    with open(bcrypt, "wb") as f:
        f.write(base64.b64encode(envelope.bcrypt_public_blob(pub)) + b"\n")
    der = pub.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    print(STEPS.format(out=out, fp=hashlib.sha256(der).hexdigest(), private=private, public=public, bcrypt=bcrypt))
    return 0


if __name__ == "__main__":
    sys.exit(main())
