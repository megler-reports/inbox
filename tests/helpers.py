"""Reports made the way Megler makes them, from the TEST fixtures, for the tests to bend one way or another."""

from __future__ import annotations

import base64
import copy
import datetime as dt
import hashlib
import json
import os
from typing import Callable, List, Optional, Tuple

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa

from worker import archive, canonical, config, envelope, summary as summ, tpm
from worker.memory import MemoryBackend
from worker.pipeline import Worker

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIX = os.path.join(ROOT, "shared", "fixtures")
KEYS = os.path.join(FIX, "keys")
NOW = dt.datetime(2026, 12, 1, 10, 1, 0, tzinfo=dt.timezone.utc)


def _key(name):
    with open(os.path.join(KEYS, name), "rb") as f:
        return serialization.load_pem_private_key(f.read(), password=None)


PROJECT = _key("TEST-ONLY-project-key.private.pem")
DEVICE = _key("TEST-ONLY-device-key.private.pem")
AIK = _key("TEST-ONLY-aik.private.pem")
TRUST = tpm.Trust.load(os.path.join(FIX, "trust"))


def fixture(*parts) -> bytes:
    with open(os.path.join(FIX, *parts), "rb") as f:
        return f.read()


def sample_files() -> List[Tuple[str, bytes]]:
    return [("megler.log", fixture("sample-log", "megler.log")), ("package.txt", fixture("sample-log", "package.txt"))]


def base_report(report_id: str = "0" * 31 + "1") -> dict:
    """report.json of the fixture, without its files list and signature, under another report id."""
    s = json.loads(fixture("report-app", "report.json"))
    s["report_id"] = report_id
    for k in ("sig", "files"):
        s.pop(k, None)
    return s


def attestation_for(key, *, attributes: Optional[int] = None, aik=None, wrong_name: bool = False) -> str:
    """device_key.attestation for `key` as Windows would make it, from the TEST AIK (the chain from the fixture)."""
    raw = tpm.marshal_rsa_public(key.public_key(), **({"attributes": attributes} if attributes is not None else {}))
    name = tpm.name_of(raw if not wrong_name else raw + b"x", tpm.ALG_SHA256)
    attest = tpm.marshal_attest(name)
    sig = (aik or AIK).sign(attest, padding.PKCS1v15(), hashes.SHA256())
    blob = b"MPCP" + bytes(44) + len(raw).to_bytes(2, "big") + raw + bytes(16)
    att = tpm.build_kads(attest, tpm.marshal_rsassa(sig), blob)
    original = base64.b64decode(json.loads(fixture("report-app", "report.json"))["device_key"]["attestation"])
    _, chain = tpm.split_container(original)
    return base64.b64encode(tpm.join_container(att, chain)).decode("ascii")


def spki(key) -> str:
    der = key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return base64.b64encode(der).decode("ascii")


def sign(s: dict, key) -> str:
    data = canonical.signed_bytes(s)
    if isinstance(key, rsa.RSAPrivateKey):
        sig = key.sign(data, padding.PKCS1v15(), hashes.SHA256())
    else:
        from cryptography.hazmat.primitives.asymmetric import utils
        r, s_ = utils.decode_dss_signature(key.sign(data, ec.ECDSA(hashes.SHA256())))
        n = (key.curve.key_size + 7) // 8
        sig = r.to_bytes(n, "big") + s_.to_bytes(n, "big")
    return base64.b64encode(sig).decode("ascii")


class Report:
    """A report to post as Megler makes it: report.json (s) signed and zipped with the files, encrypted, the public
    header (header) for the issue's body; with hooks to break each part on purpose."""

    def __init__(self, report_id: str = "0" * 31 + "1", *, files=None, key="hello", mutate: Optional[Callable] = None,
                 zip_bytes: Optional[bytes] = None, blob_hook: Optional[Callable] = None,
                 header_hook: Optional[Callable] = None):
        self.s = base_report(report_id)
        if mutate:
            mutate(self.s)
        self.files = files if files is not None else sample_files()
        self.s["files"] = archive.files_list(self.files)
        self.key = None
        if key == "hello":
            self.key = DEVICE
            self.s["device_key"] = {"kind": "hello-attested", "pub": spki(DEVICE), "attestation": attestation_for(DEVICE)}
        elif key == "tpm-no-attestation":
            self.key = DEVICE
            self.s["device_key"] = {"kind": "tpm", "pub": spki(DEVICE)}
        elif key == "system-id":
            self.s["device_key"] = {"kind": "system-id", "id_hash": hashlib.sha256(b"made-up system id").hexdigest()}
        elif key == "none":
            self.s["device_key"] = {"kind": "none"}
        elif isinstance(key, dict):
            self.key = key.pop("_signer", None)
            self.s["device_key"] = key
        if self.key is not None:
            self.s["sig"] = sign(self.s, self.key)
        self._zip_bytes, self._blob_hook, self._header_hook = zip_bytes, blob_hook, header_hook
        self.seal()

    def seal(self) -> "Report":
        """The ZIP, the blob and the header from s as it is now (not signed again: a test that changes s after the
        signature gets a report whose signature no longer holds)."""
        self.plaintext = self._zip_bytes if self._zip_bytes is not None else archive.build(self.files, self.s)
        blob = envelope.encrypt(self.plaintext, PROJECT.public_key())
        if self._blob_hook:
            blob = self._blob_hook(blob)
        self.blob = blob
        self.header = summ.header_of(self.s, hashlib.sha256(blob).hexdigest(), len(summ.split_blob(blob)))
        if self._header_hook:
            self._header_hook(self.header)
        return self

    @property
    def title(self) -> str:
        return f"report v1 {self.header['report_id']}"

    @property
    def body(self) -> str:
        return summ.issue_body(self.header)

    @property
    def parts(self) -> List[str]:
        return summ.split_blob(self.blob)

    def post(self, mem: MemoryBackend, *, author: str = config.BOT_LOGIN, created: dt.datetime = NOW, parts=None):
        issue = mem.add_issue(self.title, self.body, author, created)
        for p in (self.parts if parts is None else parts):
            mem.add_comment(issue.number, author, p)
        return issue


def map_index_files() -> dict:
    return {"maps/0.1.0.844/arm.json": fixture("maps", "0.1.0.844", "arm.json")}


def worker(mem: MemoryBackend, now: dt.datetime = NOW, lines: Optional[list] = None) -> Worker:
    return Worker(mem, PROJECT, trust=TRUST, now=lambda: now, sleep=lambda s: None,
                  log=(lines.append if lines is not None else (lambda s: None)))


def fresh_backend() -> MemoryBackend:
    return MemoryBackend(map_index_files())


def change_log(transform: Callable[[str], str]) -> List[Tuple[str, bytes]]:
    files = sample_files()
    return [(n, transform(d.decode("utf-8")).encode("utf-8")) if n == "megler.log" else (n, d) for n, d in files]


def deep(s: dict) -> dict:
    return copy.deepcopy(s)
