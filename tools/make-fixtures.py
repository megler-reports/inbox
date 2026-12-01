#!/usr/bin/env python3
"""Makes shared/fixtures: TEST-ONLY keys, a made-up scrubbed Megler log, and two sample reports encrypted with the TEST
project key, so Megler's C++ side can check what it makes against what the worker takes.

    python tools/make-fixtures.py              keeps the keys there are, remakes the rest
    python tools/make-fixtures.py --new-keys   new TEST keys too

Every key here is for tests only and is public in this repo: never let Megler's release use one. The real project key
comes from tools/make-project-key.py, on the owner's PC.
"""

from __future__ import annotations

import argparse
import base64
import datetime as dt
import hashlib
import json
import os
import random
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import padding, rsa  # noqa: E402
from cryptography.x509.oid import NameOID  # noqa: E402

from worker import archive, canonical, envelope, summary as summ, tpm  # noqa: E402

FIX = os.path.join(ROOT, "shared", "fixtures")
KEYS = os.path.join(FIX, "keys")
WHEN = dt.datetime(2026, 12, 1, 10, 0, 0, tzinfo=dt.timezone.utc)
APP_ID = "5f0c2b7e9a1d4c3b8e6f0a2d4b6c8e10"
ALL_ID = "a3e1c5d7f9b2048e6c1a3f5d7b9e0c2a"


def write(path: str, data, mode: str = "wb") -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, mode, **({"newline": "\n", "encoding": "utf-8"} if "b" not in mode else {})) as f:
        f.write(data)


def private_pem(key) -> bytes:
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())


def public_pem(key) -> bytes:
    return key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)


def spki_b64(key) -> str:
    der = key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return base64.b64encode(der).decode("ascii")


def load_or_make(name: str, bits: int, new: bool):
    path = os.path.join(KEYS, name)
    if os.path.exists(path) and not new:
        with open(path, "rb") as f:
            return serialization.load_pem_private_key(f.read(), password=None)
    key = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    write(path, private_pem(key))
    return key


def cert(subject: str, issuer: str, pub, signer, *, ca: bool, aik: bool, serial: int) -> x509.Certificate:
    b = (x509.CertificateBuilder()
         .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject)]))
         .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer)]))
         .public_key(pub).serial_number(serial)
         .not_valid_before(dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc))
         .not_valid_after(dt.datetime(2036, 1, 1, tzinfo=dt.timezone.utc))
         .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True))
    if aik:
        b = b.add_extension(x509.ExtendedKeyUsage([tpm.EKU_AIK]), critical=False)
    return b.sign(signer, hashes.SHA256())


# --- the made-up log (every value invented; the personal ones already scrubbed, as Megler sends them) ---

def sample_log() -> str:
    pkg = "com.example.notes"
    shared = r"C:\Data\Users\DefApps\AppData\Local\Publishers\7p434m16tbgc6\shared"
    lines = [
        "10:00:00.100 I shell: the UI thread is 1396",
        "10:00:00.100 I shell: Megler for Windows 10 Mobile 0.1.0.844 (ARM, Windows.Mobile 10.0.15254.603), its package 0.1.844.1",
        rf"10:00:00.101 I shell: logs: mirrored to {shared}\logs\MeglerApp.{pkg}.4d2a6c8e0b1f3a5c7e9d1b3f5a7, for Save All Logs",
        "10:00:00.101 I shell: memory: Windows changes the app's limit from 2.00 GB to 2.00 GB; 2.00 GB limit, 11.0 MB in use",
        "10:00:00.180 I shell: app: launched (previous state 0)",
        "10:00:00.180 I shell: start: looking for a diagnosis asked for over USB",
        "10:00:00.195 I shell: start: reading the settings",
        rf"10:00:00.195 I shell: app package: this is {pkg}'s own package; Android's files in {shared}\android\0.1.0.844",
        "10:00:00.195 I shell: settings: megler.gles=angle megler.googlePlay=yes megler.googleServices=google megler.renderCap=0",
        "10:00:00.195 I shell: start: starting the core",
        rf"10:00:00.195 I shell: LocalState: C:\Data\Users\DefApps\AppData\Local\Packages\MeglerApp.{pkg}.4d2a6c8e0b1f3a5c7e9d1b3f5a7_7p434m16tbgc6\LocalState",
        f"10:00:00.195 I shell: storage: the install folder on C:, LocalState on C:, the shared folder on C: ({shared}); Windows on C:",
        "10:00:00.195 I shell: memory: 2.00 GB limit, 11.7 MB in use",
        "10:00:00.195 I shell: phone: HP Elite x3 (HP Elite x3), 3.20 GB of memory, 2.18 GB of it free",
        "10:00:00.195 I shell: disk: LocalState's 10.8 GB free of 55.4 GB",
        "10:00:00.195 I shell: ANGLE: In the package",
        "10:00:00.211 I megler core on win32-arm",
        "10:00:00.211 I shell: core 0.1: ready to run Android code",
        "10:00:00.211 I phone: the language and region are en-GB",
        "10:00:00.226 I shell: library: 1 APKs in LocalState\\apks, 0 to read",
        "10:00:00.351 I shell: start: the window is shown, 0.3 s after the launch (0.4 s after the process began)",
        "10:00:00.383 I shell: app: visible",
        "10:00:00.604 I shell: app package: opening " + pkg,
        "10:00:00.604 I shell: ui: showing Example Notes",
        "10:00:01.236 I shell: player: panel 411x731 DIPs at scale 3.50 (1440x2560 pixels, 494 dpi), render cap 0 -> surface 1440x2560, density 560, turned 0 degrees",
        "10:00:01.299 I phone: the time zone is Europe/London",
        "10:00:01.299 I shell: phone: the battery is at 64 %, not charging",
        "10:00:01.727 I phone: a SIM, [removed:sim] (23415), network type 13",
        "10:00:01.727 I shell: phone: a SIM, [removed:sim] (23415), network type 13",
        '10:00:01.890 I shell: bluetooth: Windows has an LE central, the radio off, the phone named "[removed:device-name]"; paired with 0 LE device(s)',
        "10:00:02.010 I shell: session: starting app.apk (com.example.notes) at 1440x2560, 560 dpi, turned 0 degrees",
        "10:00:02.011 I shell: session: graphics: ANGLE",
        "10:00:02.012 I shell: session: Google Play services: Google's own",
        "10:00:02.300 I shell: gfx: Direct2D 1.1 or later, DirectWrite 2 or later; canvases draw on the graphics processor (Qualcomm Adreno 530, Direct3D feature level 11_1)",
        "10:00:02.450 I shell: session: running",
        "10:00:03.100 I I/Notes: sync account [removed:email] signed in",
        "10:00:03.120 I D/Notes: device_id=[removed:device-id] android_id=[removed:android-id]",
        "10:00:03.400 I D/OkHttp: --> GET https://api.example.com/v1/notes?access_token=[removed:secret]&page=1",
        "10:00:03.700 I D/OkHttp: <-- 200 OK https://api.example.com/v1/notes (300ms)",
        "10:00:04.900 W W/Notes: render thread slow: 41 ms",
        "10:00:05.012 E host: nothing handled this and Windows ends the process: exception 0xc0000005 at 00401dbe (Megler.exe+0x1dbe), lr 0044bd3a sp 3d6fe860 (lr in Megler.exe+0x4bd3a), thread 3208",
        "10:00:05.012 E host:   in Megler.exe+0x1dbe, called from Megler.exe+0x4bd3a",
        "  on the stack: Megler.exe+0x4bd3a, libnotes.so+0x1f2a4, libc++_shared.so+0xd3f1c, Megler.exe+0x700000",
        "10:00:05.013 I shell: app: suspending",
    ]
    return "\n".join(lines) + "\n"


def big_prev_log(seed: int = 844) -> str:
    """A previous run's log of some 3000 lines, enough for an 'all' report of several parts."""
    rnd = random.Random(seed)
    out = ["09:10:00.000 I shell: the UI thread is 1188",
           "09:10:00.000 I shell: Megler for Windows 10 Mobile 0.1.0.843 (ARM, Windows.Mobile 10.0.15254.603)",
           "09:10:00.120 I shell: phone: HP Elite x3 (HP Elite x3), 3.20 GB of memory, 2.20 GB of it free",
           "09:10:00.300 I shell: app package: opening com.example.notes"]
    t = 9 * 3600 + 600
    for i in range(3000):
        t += rnd.randint(0, 2)
        stamp = f"{t // 3600:02d}:{t // 60 % 60:02d}:{t % 60:02d}.{rnd.randint(0, 999):03d}"
        out.append(f"{stamp} I ld: page {rnd.getrandbits(32):08x} of libnotes.so mapped at {rnd.getrandbits(32):08X} "
                   f"({rnd.getrandbits(64):016x})")
    return "\n".join(out) + "\n"


def report(folder: str, r: dict, files, project_pub, device_key, *, aes_key: bytes, nonce: bytes) -> None:
    """A report as Megler makes it: report.json (with the files list, signed by the device key) zipped with the files,
    encrypted, cut into parts; the public header for the issue's body."""
    r["files"] = archive.files_list(files)
    signed = canonical.signed_bytes(r)
    if device_key is not None:
        r["sig"] = base64.b64encode(device_key.sign(signed, padding.PKCS1v15(), hashes.SHA256())).decode("ascii")
    plaintext = archive.build(files, r)
    blob = envelope.encrypt(plaintext, project_pub, aes_key=aes_key, nonce=nonce)
    parts = summ.split_blob(blob)
    header = summ.header_of(r, hashlib.sha256(blob).hexdigest(), len(parts))
    os.makedirs(folder, exist_ok=True)
    for old in os.listdir(folder):
        os.remove(os.path.join(folder, old))
    write(os.path.join(folder, "title.txt"), f"report v1 {r['report_id']}\n", "w")
    write(os.path.join(folder, "body.md"), summ.issue_body(header) + "\n", "w")
    for i, p in enumerate(parts, 1):
        write(os.path.join(folder, f"part-{i}.txt"), p + "\n", "w")
    write(os.path.join(folder, "header.json"), json.dumps(header, indent=2) + "\n", "w")
    write(os.path.join(folder, "report.json"), canonical.dumps(r))
    write(os.path.join(folder, "signed-bytes.json"), signed)
    write(os.path.join(folder, "plaintext.zip"), plaintext)
    gcm = blob[2 + 384 + 12:]
    write(os.path.join(folder, "known-answers.json"), json.dumps({
        "about": "AES-GCM is deterministic for a given key and nonce: with these, Megler's BCrypt must give this "
                 "ciphertext||tag for plaintext.zip. RSA-OAEP is not (random padding): check it by having the worker "
                 "decrypt what Megler makes (python -m worker check). TEST values only.",
        "aes_key_hex": aes_key.hex(), "nonce_hex": nonce.hex(),
        "plaintext_sha256": hashlib.sha256(plaintext).hexdigest(),
        "gcm_ciphertext_and_tag_sha256": hashlib.sha256(gcm).hexdigest(), "gcm_length": len(gcm),
        "blob_sha256": hashlib.sha256(blob).hexdigest(), "blob_length": len(blob),
        "signed_bytes_sha256": hashlib.sha256(signed).hexdigest(),
        "sig_b64": r.get("sig"),
    }, indent=2) + "\n", "w")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--new-keys", action="store_true")
    args = ap.parse_args()

    project = load_or_make("TEST-ONLY-project-key.private.pem", 3072, args.new_keys)
    device = load_or_make("TEST-ONLY-device-key.private.pem", 2048, args.new_keys)
    aik = load_or_make("TEST-ONLY-aik.private.pem", 2048, args.new_keys)
    root = load_or_make("TEST-ONLY-attestation-root.private.pem", 2048, args.new_keys)
    write(os.path.join(KEYS, "TEST-ONLY-project-key.public.pem"), public_pem(project))
    write(os.path.join(KEYS, "TEST-ONLY-project-key.public.bcrypt.b64"),
          base64.b64encode(envelope.bcrypt_public_blob(project.public_key())) + b"\n")

    root_cert = cert("TEST-ONLY Megler attestation root", "TEST-ONLY Megler attestation root", root.public_key(), root,
                     ca=True, aik=False, serial=1)
    aik_cert = cert("TEST-ONLY AIK", "TEST-ONLY Megler attestation root", aik.public_key(), root, ca=False, aik=True,
                    serial=2)
    write(os.path.join(FIX, "trust", "TEST-ONLY-attestation-root.pem"), root_cert.public_bytes(serialization.Encoding.PEM))

    # The Hello key's attestation as Windows would give it, made with the TEST AIK.
    pub_raw = tpm.marshal_rsa_public(device.public_key())
    name = tpm.name_of(pub_raw, tpm.ALG_SHA256)
    attest = tpm.marshal_attest(name)
    aik_sig = aik.sign(attest, padding.PKCS1v15(), hashes.SHA256())
    key_blob = b"MPCP" + bytes(44) + len(pub_raw).to_bytes(2, "big") + pub_raw + bytes(16)
    att_buf = tpm.build_kads(attest, tpm.marshal_rsassa(aik_sig), key_blob)
    chain_buf = aik_cert.public_bytes(serialization.Encoding.DER) + root_cert.public_bytes(serialization.Encoding.DER)
    container = tpm.join_container(att_buf, chain_buf)

    write(os.path.join(FIX, "maps", "0.1.0.844", "arm.json"), json.dumps({
        "format": "megler-map-index", "version": 1, "megler": "0.1.0.844", "arch": "arm",
        "modules": {"Megler.exe": {"from": "Megler_0.1.0.844.map", "stamp": "6b0dd523", "base": "0x400000",
                                   "image_end": "0xc7c000", "code": [["0x1000", "0x4fa3b8"]]}}}, indent=2) + "\n", "w")

    log = sample_log()
    package_txt = ("MeglerApp.com.example.notes.4d2a6c8e0b1f3a5c7e9d1b3f5a7_0.1.844.1_arm__7p434m16tbgc6\n"
                   "Megler 0.1.0.844, ARM, Windows.Mobile 10.0.15254.603\nthe app: com.example.notes, Example Notes\n")
    write(os.path.join(FIX, "sample-log", "megler.log"), log, "w")
    write(os.path.join(FIX, "sample-log", "package.txt"), package_txt, "w")

    base = {
        "v": 1, "created": WHEN.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "megler": {"version": "0.1.0.844", "arch": "ARM", "build": "release"},
        "os": {"name": "Windows.Mobile", "version": "10.0.15254.603", "arch": "ARM"},
        "device": {"manufacturer": "HP", "model": "Elite x3", "ram_mb": 3276, "soc": "Snapdragon 820",
                   "gpu": "Qualcomm Adreno 530"},
        "tier": "T4", "graphics": "ANGLE", "flags": [], "status": "broken",
    }
    app = dict(base, report_id=APP_ID, kind="app",
               app={"package": "com.example.notes", "name": "Example Notes", "version_name": "3.2.1", "version_code": 30201},
               comment="Crashes when I open a note with a picture. Sent from [removed:email].",
               device_key={"kind": "hello-attested", "pub": spki_b64(device),
                           "attestation": base64.b64encode(container).decode("ascii")})
    report(os.path.join(FIX, "report-app"), app,
           [("megler.log", log.encode("utf-8")), ("package.txt", package_txt.encode("utf-8"))],
           project.public_key(), device, aes_key=bytes(range(32)), nonce=bytes(range(100, 112)))

    all_files = [
        ("Megler/megler.log", log.encode("utf-8")),
        ("MeglerApp.com.example.notes.4d2a6c8e0b1f3a5c7e9d1b3f5a7/megler.log", log.encode("utf-8")),
        ("MeglerApp.com.example.notes.4d2a6c8e0b1f3a5c7e9d1b3f5a7/megler.prev.log", big_prev_log().encode("utf-8")),
        ("MeglerApp.com.example.notes.4d2a6c8e0b1f3a5c7e9d1b3f5a7/package.txt", package_txt.encode("utf-8")),
        ("summary.txt", b"Megler's logs\n\nSaved: 2026-12-01 10:00:30 (UTC+00:00)\nMegler: 0.1.0.844\n"),
    ]
    allr = dict(base, report_id=ALL_ID, kind="all", app=["com.example.notes"], status="partial", comment="",
                device_key={"kind": "none"})
    report(os.path.join(FIX, "report-all"), allr, all_files, project.public_key(), None,
           aes_key=bytes(range(32, 64)), nonce=bytes(range(200, 212)))
    print("fixtures written to", FIX)
    return 0


if __name__ == "__main__":
    sys.exit(main())
