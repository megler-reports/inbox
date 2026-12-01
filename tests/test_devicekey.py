import base64
import datetime as dt
import hashlib
import struct
import unittest

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.serialization import pkcs7
from cryptography.x509.oid import NameOID

from tests import helpers as h
from worker import devicekey, tpm
from worker.errors import Reject


def summary_with(key_doc, signer=None):
    r = h.Report(key=dict(key_doc, _signer=signer) if signer is not None else key_doc)
    return r.s


class DeviceKeys(unittest.TestCase):
    def test_hello_attested(self):
        s = h.Report().s
        v = devicekey.evaluate(s, h.TRUST, h.NOW)
        self.assertTrue(v.attested)
        self.assertEqual(v.quarantine, [])
        der = base64.b64decode(s["device_key"]["pub"])
        self.assertEqual(v.identity, "key:" + hashlib.sha256(der).hexdigest())

    def test_bad_signature_rejects(self):
        s = h.Report().s
        s["status"] = "works"  # changed after signing
        with self.assertRaises(Reject) as c:
            devicekey.evaluate(s, h.TRUST, h.NOW)
        self.assertEqual(c.exception.code, "signature")

    def test_signature_by_another_key(self):
        other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        s = h.Report().s
        s["sig"] = h.sign(s, other)
        with self.assertRaises(Reject) as c:
            devicekey.evaluate(s, h.TRUST, h.NOW)
        self.assertEqual(c.exception.code, "signature")

    def test_weak_or_odd_keys(self):
        small = rsa.generate_private_key(public_exponent=65537, key_size=1024)
        p384 = ec.generate_private_key(ec.SECP384R1())
        for key in (small, p384):
            with self.subTest(key=type(key).__name__):
                s = summary_with({"kind": "tpm", "pub": h.spki(key)}, key)
                with self.assertRaises(Reject) as c:
                    devicekey.evaluate(s, h.TRUST, h.NOW)
                self.assertEqual(c.exception.code, "key")

    def test_ec_key_raw_and_der(self):
        key = ec.generate_private_key(ec.SECP256R1())
        s = summary_with({"kind": "tpm", "pub": h.spki(key)}, key)
        v = devicekey.evaluate(s, h.TRUST, h.NOW)
        self.assertEqual(v.quarantine, ["attestation-missing"])
        s["sig"] = base64.b64encode(key.sign(devicekey.canonical.signed_bytes(s), ec.ECDSA(hashes.SHA256()))).decode()
        devicekey.evaluate(s, h.TRUST, h.NOW)

    def test_quarantine_kinds(self):
        for kind, reason in (("tpm-no-attestation", "attestation-missing"), ("system-id", "system-id"),
                             ("none", "no device key")):
            with self.subTest(kind):
                v = devicekey.evaluate(h.Report(key=kind).s, h.TRUST, h.NOW)
                self.assertFalse(v.attested)
                self.assertTrue(v.quarantine[0].startswith(reason))
        self.assertTrue(devicekey.evaluate(h.Report(key="system-id").s, h.TRUST, h.NOW).identity.startswith("sid:"))
        self.assertEqual(devicekey.evaluate(h.Report(key="none").s, h.TRUST, h.NOW).identity, "none")

    def _attested(self, attestation):
        s = summary_with({"kind": "hello-attested", "pub": h.spki(h.DEVICE), "attestation": attestation}, h.DEVICE)
        return devicekey.evaluate(s, h.TRUST, h.NOW)

    def test_attestation_failures_quarantine(self):
        other_aik = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        other_device = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cases = {
            "another key attested": h.attestation_for(other_device),
            "key may leave the TPM": h.attestation_for(h.DEVICE, attributes=tpm.SENSITIVE_DATA_ORIGIN),
            "signed by another AIK": h.attestation_for(h.DEVICE, aik=other_aik),
            "name of nothing in the blob": h.attestation_for(h.DEVICE, wrong_name=True),
            "garbage": base64.b64encode(b"\x01\x00\x00\x00x\x01\x00\x00\x00y").decode(),
        }
        for what, att in cases.items():
            with self.subTest(what):
                v = self._attested(att)
                self.assertFalse(v.attested, what)
                self.assertTrue(v.quarantine and v.quarantine[0].startswith("attestation-"), v.quarantine)

    def test_no_trusted_root(self):
        s = h.Report().s
        v = devicekey.evaluate(s, tpm.Trust(), h.NOW)
        self.assertFalse(v.attested)
        self.assertIn("no trusted roots", v.quarantine[0])

    def test_out_of_time(self):
        v = devicekey.evaluate(h.Report().s, h.TRUST, dt.datetime(2040, 1, 1, tzinfo=dt.timezone.utc))
        self.assertIn("out of its time", v.quarantine[0])


class Attestation(unittest.TestCase):
    """The attestation's containers as Windows may give them."""

    def parts(self):
        att, chain = tpm.split_container(base64.b64decode(h.Report().s["device_key"]["attestation"]))
        return att, chain

    def test_kast_wrapper(self):
        att, chain = self.parts()
        kast = struct.pack("<7I", tpm.KAST, 1, 2, 28, 4, len(att), 3) + b"idb!" + att + b"aik"
        out = tpm.verify(tpm.join_container(kast, chain), h.DEVICE.public_key(), h.TRUST, h.NOW)
        self.assertEqual(out["chain"], 2)

    def test_pkcs7_and_pem_chains(self):
        att, chain = self.parts()
        certs = tpm.load_chain(chain)
        p7 = pkcs7.serialize_certificates(certs, serialization.Encoding.DER)
        pem = b"".join(c.public_bytes(serialization.Encoding.PEM) for c in certs)
        for what, data in (("pkcs7", p7), ("pem", pem)):
            with self.subTest(what):
                tpm.verify(tpm.join_container(att, data), h.DEVICE.public_key(), h.TRUST, h.NOW)

    def test_raw_signature(self):
        att, chain = self.parts()
        ka = tpm.parse_kads(att)
        raw = h.AIK.sign(ka.key_attest, padding.PKCS1v15(), hashes.SHA256())
        att2 = tpm.build_kads(ka.key_attest, raw, ka.key_blob)
        tpm.verify(tpm.join_container(att2, chain), h.DEVICE.public_key(), h.TRUST, h.NOW)

    def test_pinned_root_carried_by_the_chain(self):
        att, chain = self.parts()
        root = [c for c in tpm.load_chain(chain) if c.issuer == c.subject][0]
        pinned = tpm.Trust(pinned={tpm.fingerprint(root)})
        tpm.verify(tpm.join_container(att, chain), h.DEVICE.public_key(), pinned, h.NOW)
        aik_only = [c for c in tpm.load_chain(chain) if c.issuer != c.subject][0].public_bytes(serialization.Encoding.DER)
        with self.assertRaises(tpm.AttestationError):
            tpm.verify(tpm.join_container(att, aik_only), h.DEVICE.public_key(), pinned, h.NOW)

    def test_aik_without_eku(self):
        att, chain = self.parts()
        root_key = serialization.load_pem_private_key(h.fixture("keys", "TEST-ONLY-attestation-root.private.pem"), None)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "TEST-ONLY Megler attestation root")])
        plain = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "no eku")]))
                 .issuer_name(name).public_key(h.AIK.public_key()).serial_number(9)
                 .not_valid_before(dt.datetime(2026, 1, 1)).not_valid_after(dt.datetime(2030, 1, 1))
                 .sign(root_key, hashes.SHA256()))
        with self.assertRaises(tpm.AttestationError) as c:
            tpm.verify(tpm.join_container(att, plain.public_bytes(serialization.Encoding.DER)), h.DEVICE.public_key(),
                       h.TRUST, h.NOW)
        self.assertIn("EKU", str(c.exception))

    def test_tpm12_refused(self):
        att, chain = self.parts()
        att = att[:4] + struct.pack("<I", 1) + att[8:]
        with self.assertRaises(tpm.AttestationError):
            tpm.verify(tpm.join_container(att, chain), h.DEVICE.public_key(), h.TRUST, h.NOW)


if __name__ == "__main__":
    unittest.main()
