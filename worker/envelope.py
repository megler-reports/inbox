"""The log's envelope (protocol-v1.md, "Encryption"):

    blob = u16 big-endian length of the wrapped key (384) || wrapped key || nonce (12) || AES-256-GCM ciphertext || tag (16)

The wrapped key is the AES key under RSA-OAEP (SHA-256, MGF1-SHA-256, no label) with the project's RSA-3072 public key.
No associated data. ct_sha256 is SHA-256 of the whole blob.
"""

from __future__ import annotations

import hashlib
import os
import struct
from typing import Optional

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from . import config
from .errors import Reject

OAEP = padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
NONCE_LEN = 12
TAG_LEN = 16


def load_private_key(pem: bytes) -> rsa.RSAPrivateKey:
    key = serialization.load_pem_private_key(pem, password=None)
    if not isinstance(key, rsa.RSAPrivateKey) or key.key_size != config.RSA_BITS:
        raise ValueError(f"the project key is not RSA-{config.RSA_BITS}")
    return key


def load_public_key(pem: bytes) -> rsa.RSAPublicKey:
    key = serialization.load_pem_public_key(pem)
    if not isinstance(key, rsa.RSAPublicKey) or key.key_size != config.RSA_BITS:
        raise ValueError(f"the project key is not RSA-{config.RSA_BITS}")
    return key


def bcrypt_public_blob(public_key: rsa.RSAPublicKey) -> bytes:
    """The key as Windows CNG imports it (BCryptImportKeyPair, BCRYPT_RSAPUBLIC_BLOB): BCRYPT_RSAKEY_BLOB ('RSA1',
    bits, exponent and modulus lengths, no primes; little-endian) then the exponent and the modulus, big-endian."""
    n = public_key.public_numbers()
    e = n.e.to_bytes((n.e.bit_length() + 7) // 8, "big")
    m = n.n.to_bytes(public_key.key_size // 8, "big")
    return struct.pack("<6I", 0x31415352, public_key.key_size, len(e), len(m), 0, 0) + e + m


def encrypt(plaintext: bytes, public_key: rsa.RSAPublicKey, *, aes_key: Optional[bytes] = None,
            nonce: Optional[bytes] = None) -> bytes:
    """What Megler does (fixtures and tests use it). aes_key and nonce only for known-answer fixtures."""
    aes_key = aes_key if aes_key is not None else os.urandom(32)
    nonce = nonce if nonce is not None else os.urandom(NONCE_LEN)
    wrapped = public_key.encrypt(aes_key, OAEP)
    return struct.pack(">H", len(wrapped)) + wrapped + nonce + AESGCM(aes_key).encrypt(nonce, plaintext, None)


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def decrypt(blob: bytes, private_key: rsa.RSAPrivateKey) -> bytes:
    if len(blob) < 2 + config.WRAPPED_KEY_LEN + NONCE_LEN + TAG_LEN:
        raise Reject("envelope", f"{len(blob)} bytes is too short")
    (n,) = struct.unpack(">H", blob[:2])
    if n != config.WRAPPED_KEY_LEN:
        hint = " (written little-endian?)" if struct.unpack("<H", blob[:2])[0] == config.WRAPPED_KEY_LEN else ""
        raise Reject("envelope", f"wrapped key length {n}, not {config.WRAPPED_KEY_LEN}{hint}")
    wrapped = blob[2:2 + n]
    nonce = blob[2 + n:2 + n + NONCE_LEN]
    ct = blob[2 + n + NONCE_LEN:]
    try:
        aes_key = private_key.decrypt(wrapped, OAEP)
    except ValueError:
        raise Reject("decrypt", "the AES key does not unwrap with the project's key")
    if len(aes_key) != 32:
        raise Reject("decrypt", f"an AES key of {len(aes_key)} bytes")
    try:
        return AESGCM(aes_key).decrypt(nonce, ct, None)
    except InvalidTag:
        raise Reject("decrypt", "AES-GCM tag mismatch")
