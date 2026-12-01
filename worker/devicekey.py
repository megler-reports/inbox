"""The report's device key: its signature over the canonical report.json, its attestation, and who it is for rate limits
and bans (protocol-v1.md, "Device keys")."""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
from dataclasses import dataclass, field
from typing import List, Optional

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa, utils

from . import canonical, tpm
from .errors import Reject


@dataclass
class KeyVerdict:
    kind: str
    identity: str                  # key:<sha256 of the SPKI> | sid:<id_hash> | none
    attested: bool = False
    quarantine: List[str] = field(default_factory=list)
    details: dict = field(default_factory=dict)


def load_spki(b64: str):
    try:
        der = base64.b64decode(b64, validate=True)
        key = serialization.load_der_public_key(der)
    except (ValueError, UnsupportedAlgorithm):
        raise Reject("key", "device_key.pub is not a public key (SPKI DER)")
    if isinstance(key, rsa.RSAPublicKey):
        if key.key_size < 2048:
            raise Reject("key", "an RSA device key under 2048 bits")
    elif isinstance(key, ec.EllipticCurvePublicKey):
        if not isinstance(key.curve, ec.SECP256R1):
            raise Reject("key", "an EC device key not on P-256")
    else:
        raise Reject("key", "a device key neither RSA nor EC P-256")
    return key, der


def verify_signature(key, message: bytes, sig_b64: str) -> None:
    try:
        sig = base64.b64decode(sig_b64, validate=True)
    except ValueError:
        raise Reject("signature", "sig is not base64")
    try:
        if isinstance(key, rsa.RSAPublicKey):
            key.verify(sig, message, padding.PKCS1v15(), hashes.SHA256())
        else:
            if len(sig) == 64:
                sig = utils.encode_dss_signature(int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big"))
            key.verify(sig, message, ec.ECDSA(hashes.SHA256()))
    except (InvalidSignature, ValueError):
        raise Reject("signature", "the device key's signature over report.json does not verify")


def evaluate(summary: dict, trust: tpm.Trust, at: Optional[dt.datetime] = None) -> KeyVerdict:
    """Raises Reject("key" | "signature"); a key that cannot be shown to be in a TPM gives a quarantine reason."""
    at = at or dt.datetime.now(dt.timezone.utc)
    k = summary["device_key"]
    kind = k["kind"]
    key = None
    if "pub" in k:
        key, der = load_spki(k["pub"])
        verify_signature(key, canonical.signed_bytes(summary), summary["sig"])
        identity = "key:" + hashlib.sha256(der).hexdigest()
    elif kind == "system-id":
        identity = "sid:" + k["id_hash"]
    else:
        identity = "none"
    v = KeyVerdict(kind=kind, identity=identity)
    if kind in ("hello-attested", "tpm"):
        if "attestation" not in k:
            v.quarantine.append("attestation-missing")
        else:
            try:
                container = base64.b64decode(k["attestation"], validate=True)
                v.details = tpm.verify(container, key, trust, at)
                v.attested = True
            except ValueError:
                v.quarantine.append("attestation-unreadable: not base64")
            except tpm.AttestationError as e:
                v.quarantine.append("attestation-unverified: " + str(e))
    elif kind == "system-id":
        v.quarantine.append("system-id: no key in a TPM")
    else:
        v.quarantine.append("no device key")
    return v
