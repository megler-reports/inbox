"""Windows Hello's key attestation, checked as far as can be done offline (protocol-v1.md, "Device keys").

KeyCredential.GetAttestationAsync() gives, when Windows can (TPM 2.0 and an AIK certificate Microsoft issued to it):
  - AttestationBuffer: the key attestation, the structure [MS-WCCE] 2.2.2.5 calls keyAttestation (magic 'KADS',
    0x5344414B, little-endian header) -- TPMS_ATTEST from TPM2_Certify (keyAttest), the AIK's signature over it, and the
    Platform Crypto Provider's key blob holding the key's TPM2B_PUBLIC. The outer KeyAttestationStatement ('KAST',
    0x5453414B) that wraps one is taken as well.
  - CertificateChainBuffer: the AIK's certificate and the CAs above it (taken as PKCS#7, concatenated DER, or PEM).

Megler sends both in device_key.attestation as:  u32 LE len || AttestationBuffer || u32 LE len || CertificateChainBuffer

What is verified: the chain's signatures up to a trusted root (worker/trust/: certificate files, or SHA-256 fingerprints
of roots the chain carries itself), the certificates' times, the AIK certificate's EKU 2.23.133.8.3, TPMS_ATTEST's magic
and type (TPM_GENERATED, ATTEST_CERTIFY), the AIK's signature over it, the certified name being nameAlg || H(TPMT_PUBLIC)
of a TPM2B_PUBLIC in the key blob, that key being the summary's device key, and its attributes fixedTPM, fixedParent and
sensitiveDataOrigin (made in the TPM, never leaves it).

What is not: revocation (no CRL or OCSP offline), freshness (the attestation is about the key, not about this report:
the report's signature by that key is what ties the two), and the PCR state of the phone.
"""

from __future__ import annotations

import datetime as dt
import glob
import hashlib
import json
import os
import struct
from dataclasses import dataclass, field
from typing import List, Optional, Sequence, Tuple

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa, utils
from cryptography.hazmat.primitives.serialization import pkcs7

TRUST_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "trust")

KADS = 0x5344414B
KAST = 0x5453414B
TPM_GENERATED = 0xFF544347
ST_ATTEST_CERTIFY = 0x8017
ALG_RSA, ALG_ECC, ALG_NULL = 0x0001, 0x0023, 0x0010
ALG_SHA1, ALG_SHA256, ALG_SHA384, ALG_SHA512 = 0x0004, 0x000B, 0x000C, 0x000D
ALG_RSASSA, ALG_RSAPSS, ALG_ECDSA = 0x0014, 0x0016, 0x0018
HASHES = {ALG_SHA1: hashlib.sha1, ALG_SHA256: hashlib.sha256, ALG_SHA384: hashlib.sha384, ALG_SHA512: hashlib.sha512}
CRYPTO_HASHES = {ALG_SHA1: hashes.SHA1, ALG_SHA256: hashes.SHA256, ALG_SHA384: hashes.SHA384, ALG_SHA512: hashes.SHA512}
CURVES = {0x0003: ec.SECP256R1, 0x0004: ec.SECP384R1, 0x0005: ec.SECP521R1}
FIXED_TPM, FIXED_PARENT, SENSITIVE_DATA_ORIGIN = 1 << 1, 1 << 4, 1 << 5
EKU_AIK = x509.ObjectIdentifier("2.23.133.8.3")


class AttestationError(Exception):
    pass


# --- reading TPM's big-endian structures ---

class Reader:
    def __init__(self, data: bytes):
        self.d, self.o = data, 0

    def take(self, n: int) -> bytes:
        if n < 0 or self.o + n > len(self.d):
            raise AttestationError("a TPM structure ends early")
        b = self.d[self.o:self.o + n]
        self.o += n
        return b

    def u8(self) -> int:
        return self.take(1)[0]

    def u16(self) -> int:
        return struct.unpack(">H", self.take(2))[0]

    def u32(self) -> int:
        return struct.unpack(">I", self.take(4))[0]

    def u64(self) -> int:
        return struct.unpack(">Q", self.take(8))[0]

    def tpm2b(self) -> bytes:
        return self.take(self.u16())

    def done(self) -> bool:
        return self.o == len(self.d)


@dataclass
class Attest:
    qualified_signer: bytes
    extra_data: bytes
    name: bytes
    qualified_name: bytes


def parse_attest(data: bytes) -> Attest:
    r = Reader(data)
    if r.u32() != TPM_GENERATED:
        raise AttestationError("TPMS_ATTEST's magic is not TPM_GENERATED")
    if r.u16() != ST_ATTEST_CERTIFY:
        raise AttestationError("TPMS_ATTEST is not from TPM2_Certify")
    signer = r.tpm2b()
    extra = r.tpm2b()
    r.take(17)  # clockInfo
    r.take(8)   # firmwareVersion
    name = r.tpm2b()
    qname = r.tpm2b()
    if not r.done():
        raise AttestationError("bytes after TPMS_ATTEST")
    return Attest(signer, extra, name, qname)


@dataclass
class Public:
    raw: bytes
    type: int
    name_alg: int
    attributes: int
    rsa_n: Optional[int] = None
    rsa_e: Optional[int] = None
    curve: Optional[int] = None
    ecc_x: Optional[int] = None
    ecc_y: Optional[int] = None


def parse_public(raw: bytes) -> Public:
    r = Reader(raw)
    typ, name_alg, attrs = r.u16(), r.u16(), r.u32()
    r.tpm2b()  # authPolicy
    sym = r.u16()
    if sym != ALG_NULL:
        r.u16(), r.u16()
    p = Public(raw, typ, name_alg, attrs)
    if typ == ALG_RSA:
        scheme = r.u16()
        if scheme != ALG_NULL:
            r.u16()
        bits, exponent = r.u16(), r.u32()
        n = r.tpm2b()
        if len(n) * 8 != bits:
            raise AttestationError("TPMT_PUBLIC's modulus is not keyBits long")
        p.rsa_n, p.rsa_e = int.from_bytes(n, "big"), exponent or 65537
    elif typ == ALG_ECC:
        scheme = r.u16()
        if scheme != ALG_NULL:
            r.u16()
        p.curve = r.u16()
        kdf = r.u16()
        if kdf != ALG_NULL:
            r.u16()
        p.ecc_x, p.ecc_y = int.from_bytes(r.tpm2b(), "big"), int.from_bytes(r.tpm2b(), "big")
    else:
        raise AttestationError("a TPMT_PUBLIC neither RSA nor ECC")
    if not r.done():
        raise AttestationError("bytes after TPMT_PUBLIC")
    return p


def name_of(public_raw: bytes, name_alg: int) -> bytes:
    if name_alg not in HASHES:
        raise AttestationError("a name algorithm not known")
    return struct.pack(">H", name_alg) + HASHES[name_alg](public_raw).digest()


def find_public(blob: bytes, name: bytes) -> Public:
    """The TPM2B_PUBLIC in the key blob whose name is `name` (the blob's own header is the provider's business: every
    offset is tried)."""
    if len(name) < 2:
        raise AttestationError("an empty certified name")
    alg = struct.unpack(">H", name[:2])[0]
    if alg not in HASHES:
        raise AttestationError("the certified name's algorithm is not known")
    for at in range(0, len(blob) - 2):
        size = struct.unpack(">H", blob[at:at + 2])[0]
        if size < 10 or at + 2 + size > len(blob):
            continue
        raw = blob[at + 2:at + 2 + size]
        if name_of(raw, alg) == name:
            return parse_public(raw)
    raise AttestationError("no TPM2B_PUBLIC in the key blob has the certified name")


# --- the containers ---

def split_container(data: bytes) -> Tuple[bytes, bytes]:
    """(AttestationBuffer, CertificateChainBuffer) from device_key.attestation's bytes."""
    if len(data) < 8:
        raise AttestationError("the attestation container is too short")
    (n,) = struct.unpack_from("<I", data, 0)
    if 4 + n + 4 > len(data):
        raise AttestationError("the attestation container's first length")
    att = data[4:4 + n]
    (m,) = struct.unpack_from("<I", data, 4 + n)
    if 8 + n + m != len(data):
        raise AttestationError("the attestation container's second length")
    return att, data[8 + n:]


def join_container(attestation: bytes, chain: bytes) -> bytes:
    return struct.pack("<I", len(attestation)) + attestation + struct.pack("<I", len(chain)) + chain


@dataclass
class KeyAttestation:
    platform: int
    key_attest: bytes
    signature: bytes
    key_blob: bytes


def parse_kads(data: bytes) -> KeyAttestation:
    if len(data) < 24:
        raise AttestationError("the key attestation is too short")
    magic, platform, header, n_att, n_sig, n_blob = struct.unpack_from("<6I", data, 0)
    if magic == KAST:
        _, version, platform, header, n_id, n_ka, n_aik = struct.unpack_from("<7I", data, 0)
        if version != 1 or header + n_id + n_ka + n_aik != len(data):
            raise AttestationError("a KeyAttestationStatement of another shape")
        return parse_kads(data[header + n_id:header + n_id + n_ka])
    if magic != KADS:
        raise AttestationError("not a key attestation ('KADS')")
    if platform != 2:
        raise AttestationError("not a TPM 2.0 attestation")
    if header < 24 or header + n_att + n_sig + n_blob != len(data):
        raise AttestationError("the key attestation's sizes")
    o = header
    return KeyAttestation(platform, data[o:o + n_att], data[o + n_att:o + n_att + n_sig],
                          data[o + n_att + n_sig:o + n_att + n_sig + n_blob])


def build_kads(key_attest: bytes, signature: bytes, key_blob: bytes) -> bytes:
    return struct.pack("<6I", KADS, 2, 24, len(key_attest), len(signature), len(key_blob)) + key_attest + signature + key_blob


# --- certificates ---

def load_chain(data: bytes) -> List[x509.Certificate]:
    try:
        return list(pkcs7.load_der_pkcs7_certificates(data))
    except ValueError:
        pass
    if data.lstrip().startswith(b"-----BEGIN"):
        return x509.load_pem_x509_certificates(data)
    certs, o = [], 0
    while o < len(data):
        if data[o] != 0x30 or o + 2 > len(data):
            raise AttestationError("the certificate chain is neither PKCS#7, DER nor PEM")
        ln = data[o + 1]
        if ln < 0x80:
            hdr, size = 2, ln
        else:
            k = ln & 0x7F
            if k == 0 or k > 4 or o + 2 + k > len(data):
                raise AttestationError("a certificate's length")
            hdr, size = 2 + k, int.from_bytes(data[o + 2:o + 2 + k], "big")
        try:
            certs.append(x509.load_der_x509_certificate(data[o:o + hdr + size]))
        except ValueError:
            raise AttestationError("a certificate that does not parse")
        o += hdr + size
    if not certs:
        raise AttestationError("no certificates")
    return certs


def fingerprint(cert: x509.Certificate) -> str:
    return cert.fingerprint(hashes.SHA256()).hex()


@dataclass
class Trust:
    roots: List[x509.Certificate] = field(default_factory=list)
    pinned: set = field(default_factory=set)        # SHA-256 fingerprints (lower-case hex) of roots a chain may carry

    @classmethod
    def load(cls, folder: str = TRUST_DIR) -> "Trust":
        t = cls()
        for path in sorted(glob.glob(os.path.join(folder, "*"))):
            if path.endswith((".pem", ".crt", ".cer")):
                data = open(path, "rb").read()
                t.roots += x509.load_pem_x509_certificates(data) if b"-----BEGIN" in data else \
                    [x509.load_der_x509_certificate(data)]
            elif path.endswith("pinned-roots.json"):
                with open(path, encoding="utf-8") as f:
                    for e in json.load(f)["roots"]:
                        t.pinned.add(e["sha256"].lower().replace(":", ""))
        return t

    def empty(self) -> bool:
        return not self.roots and not self.pinned


def _issued_by(child: x509.Certificate, parent: x509.Certificate) -> bool:
    try:
        child.verify_directly_issued_by(parent)
        return True
    except (ValueError, TypeError, InvalidSignature):
        return False


def _eku(cert: x509.Certificate) -> Optional[set]:
    try:
        return set(cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value)
    except x509.ExtensionNotFound:
        return None


def verify_chain(certs: Sequence[x509.Certificate], trust: Trust, at: dt.datetime) -> x509.Certificate:
    """The AIK certificate, once its chain is verified to a trusted root. Raises AttestationError."""
    if trust.empty():
        raise AttestationError("no trusted roots set up (worker/trust)")
    leaves = [c for c in certs if (_eku(c) or set()) >= {EKU_AIK}]
    if not leaves:
        raise AttestationError("no certificate with the AIK EKU 2.23.133.8.3")
    leaf = leaves[0]
    path = [leaf]
    pool = list(certs)
    while True:
        cur = path[-1]
        if not (cur.not_valid_before_utc <= at <= cur.not_valid_after_utc):
            raise AttestationError("a certificate of the chain is out of its time")
        if fingerprint(cur) in trust.pinned and _issued_by(cur, cur):
            return leaf
        for root in trust.roots:
            if fingerprint(root) == fingerprint(cur) or _issued_by(cur, root):
                if not (root.not_valid_before_utc <= at <= root.not_valid_after_utc):
                    raise AttestationError("the trusted root is out of its time")
                return leaf
        parents = [c for c in pool if c not in path and _issued_by(cur, c)]
        if not parents or len(path) > 8:
            raise AttestationError("the chain does not reach a trusted root")
        eku = _eku(parents[0])
        if eku is not None and EKU_AIK not in eku and x509.ExtendedKeyUsageOID.ANY_EXTENDED_KEY_USAGE not in eku:
            raise AttestationError("a CA of the chain is not for AIK certificates")
        path.append(parents[0])


def verify_aik_signature(aik: x509.Certificate, message: bytes, signature: bytes) -> None:
    key = aik.public_key()
    tries: List[Tuple[int, bytes]] = []
    r = Reader(signature)
    try:
        alg, h = r.u16(), r.u16()
        if alg in (ALG_RSASSA, ALG_RSAPSS):
            sig = r.tpm2b()
            if r.done():
                tries.append((alg << 16 | h, sig))
        elif alg == ALG_ECDSA:
            rr, ss = int.from_bytes(r.tpm2b(), "big"), int.from_bytes(r.tpm2b(), "big")
            if r.done():
                tries.append((alg << 16 | h, utils.encode_dss_signature(rr, ss)))
    except AttestationError:
        pass
    tries += [(ALG_RSASSA << 16 | ALG_SHA256, signature), (ALG_RSASSA << 16 | ALG_SHA1, signature)]
    for code, sig in tries:
        alg, h = code >> 16, code & 0xFFFF
        if h not in CRYPTO_HASHES:
            continue
        try:
            if alg == ALG_RSASSA and isinstance(key, rsa.RSAPublicKey):
                key.verify(sig, message, padding.PKCS1v15(), CRYPTO_HASHES[h]())
                return
            if alg == ALG_RSAPSS and isinstance(key, rsa.RSAPublicKey):
                key.verify(sig, message, padding.PSS(padding.MGF1(CRYPTO_HASHES[h]()), padding.PSS.AUTO),
                           CRYPTO_HASHES[h]())
                return
            if alg == ALG_ECDSA and isinstance(key, ec.EllipticCurvePublicKey):
                key.verify(sig, message, ec.ECDSA(CRYPTO_HASHES[h]()))
                return
        except InvalidSignature:
            continue
    raise AttestationError("the AIK's signature over the attestation does not verify")


def same_key(public: Public, key) -> bool:
    if isinstance(key, rsa.RSAPublicKey):
        n = key.public_numbers()
        return public.type == ALG_RSA and public.rsa_n == n.n and public.rsa_e == n.e
    if isinstance(key, ec.EllipticCurvePublicKey):
        n = key.public_numbers()
        curve = CURVES.get(public.curve or -1)
        return public.type == ALG_ECC and curve is not None and isinstance(key.curve, curve) and \
            public.ecc_x == n.x and public.ecc_y == n.y
    return False


def verify(container: bytes, device_key, trust: Trust, at: dt.datetime) -> dict:
    """Checks the attestation of `device_key` (a cryptography public key). Returns what was found; raises
    AttestationError with the first thing that does not hold."""
    att_buf, chain_buf = split_container(container)
    ka = parse_kads(att_buf)
    attest = parse_attest(ka.key_attest)
    public = find_public(ka.key_blob, attest.name)
    if not same_key(public, device_key):
        raise AttestationError("the attested key is not the device key")
    need = FIXED_TPM | FIXED_PARENT | SENSITIVE_DATA_ORIGIN
    if public.attributes & need != need:
        raise AttestationError("the key may leave the TPM, or was not made in it")
    certs = load_chain(chain_buf)
    aik = verify_chain(certs, trust, at)
    verify_aik_signature(aik, ka.key_attest, ka.signature)
    return {"aik_issuer": aik.issuer.rfc4514_string()[:200], "chain": len(certs)}


# --- making them (tests and fixtures only: a TEST root plays Microsoft's) ---

def marshal_rsa_public(key: rsa.RSAPublicKey, attributes: int = FIXED_TPM | FIXED_PARENT | SENSITIVE_DATA_ORIGIN | (1 << 18),
                       name_alg: int = ALG_SHA256) -> bytes:
    n = key.public_numbers()
    modulus = n.n.to_bytes(key.key_size // 8, "big")
    return (struct.pack(">HHI", ALG_RSA, name_alg, attributes) + struct.pack(">H", 0) +
            struct.pack(">H", ALG_NULL) + struct.pack(">H", ALG_NULL) + struct.pack(">HI", key.key_size,
            0 if n.e == 65537 else n.e) + struct.pack(">H", len(modulus)) + modulus)


def marshal_attest(name: bytes, extra: bytes = b"") -> bytes:
    signer = struct.pack(">H", ALG_SHA256) + b"\x11" * 32
    return (struct.pack(">IH", TPM_GENERATED, ST_ATTEST_CERTIFY) + struct.pack(">H", len(signer)) + signer +
            struct.pack(">H", len(extra)) + extra + struct.pack(">QIIB", 123456789, 7, 3, 1) + struct.pack(">Q", 0x0001000200030004) +
            struct.pack(">H", len(name)) + name + struct.pack(">H", len(name)) + name)


def marshal_rsassa(sig: bytes, h: int = ALG_SHA256) -> bytes:
    return struct.pack(">HHH", ALG_RSASSA, h, len(sig)) + sig
