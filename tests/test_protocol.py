import base64
import datetime as dt
import hashlib
import io
import json
import struct
import unittest
import zipfile

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from tests import helpers as h
from worker import archive, canonical, config, envelope, summary as summ
from worker.errors import Reject


class Canonical(unittest.TestCase):
    def test_jcs_shape(self):
        doc = {"b": [1, True, None, "x"], "a": {"z": "é/\u007f", "y": "\n\t\"\\\u0001"}}
        self.assertEqual(canonical.dumps(doc),
                         '{"a":{"y":"\\n\\t\\"\\\\\\u0001","z":"é/\u007f"},"b":[1,true,null,"x"]}'.encode("utf-8"))

    def test_refuses_floats_and_big_ints(self):
        for bad in ({"x": 1.5}, {"x": 2 ** 53}, {"x": "\ud800"}, {1: 2}, {"é": 1}):
            with self.subTest(bad=repr(bad)):
                with self.assertRaises(ValueError):
                    canonical.dumps(bad)

    def test_strict_parse(self):
        for bad in ('{"a":1,"a":2}', '{"a":1.0}', '{"a":NaN}'):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    canonical.loads_strict(bad)

    def test_signed_bytes_leave_sig_out(self):
        self.assertEqual(canonical.signed_bytes({"sig": "x", "a": 1}), b'{"a":1}')


class Header(unittest.TestCase):
    """The public header: routing only, every value of a fixed shape."""

    def setUp(self):
        self.r = h.Report()

    def test_good(self):
        header = summ.parse_body(self.r.body)
        summ.check_header(header, summ.parse_title(self.r.title), h.NOW)
        self.assertEqual(set(header), {"v", "report_id", "kind", "created", "megler", "log"})
        self.assertEqual(set(header["megler"]), {"version", "arch"})
        self.assertEqual(set(header["log"]), {"enc", "parts", "ct_sha256"})

    def test_nothing_private_in_the_public_body(self):
        body = self.r.body
        for private in ("com.example.notes", "Example Notes", "Elite", "HP", "Crashes", "Windows.Mobile", "T4",
                        "broken", self.r.s["device_key"]["pub"][:20], self.r.s["sig"][:20], "megler.log"):
            self.assertNotIn(private, body)

    def test_titles(self):
        for bad in ("report v1 ABC", "report v2 " + "0" * 32, "report v1 " + "0" * 32 + " ", "Report v1 " + "0" * 32):
            with self.subTest(bad=bad):
                with self.assertRaises(Reject) as c:
                    summ.parse_title(bad)
                self.assertEqual(c.exception.code, "title")

    def test_bodies(self):
        good = self.r.body
        for bad, code in ((good + "\nhello", "body"), ("hello " + good, "body"), ("```json\n[1]\n```", "json"),
                          ("```json\n{\"a\":1,\"a\":2}\n```", "json"), ("x" * 70000, "body")):
            with self.subTest(bad=bad[:30]):
                with self.assertRaises(Reject) as c:
                    summ.parse_body(bad)
                self.assertEqual(c.exception.code, code)

    def _bad(self, mutate, code="schema", issue_time=h.NOW):
        header = h.deep(self.r.header)
        mutate(header)
        with self.assertRaises(Reject) as c:
            summ.check_header(header, self.r.header["report_id"], issue_time)
        self.assertEqual(c.exception.code, code)

    def test_header_rejections(self):
        cases = {
            "a comment in public": lambda x: x.update(comment="hello @someone"),
            "the device in public": lambda x: x.update(device={"model": "Lumia 950"}),
            "the app in public": lambda x: x.update(app={"package": "com.example.notes"}),
            "a device key in public": lambda x: x.update(device_key={"kind": "none"}),
            "no log": lambda x: x.pop("log"),
            "build in public": lambda x: x["megler"].update(build="release"),
            "pt_size": lambda x: x["log"].update(pt_size=100),
            "v2": lambda x: x.update(v=2),
            "v true": lambda x: x.update(v=True),
            "kind": lambda x: x.update(kind="some"),
            "created form": lambda x: x.update(created="2026-12-01 10:00:00"),
            "version": lambda x: x["megler"].update(version="0.1.844"),
            "version text": lambda x: x["megler"].update(version="buy pills"),
            "arch": lambda x: x["megler"].update(arch="arm"),
            "enc": lambda x: x["log"].update(enc="aes"),
            "parts 31": lambda x: x["log"].update(parts=31),
            "ct hex": lambda x: x["log"].update(ct_sha256="X" * 64),
        }
        for what, mutate in cases.items():
            with self.subTest(what):
                self._bad(mutate)

    def test_report_id_and_created(self):
        self._bad(lambda x: x.update(report_id="f" * 32), "report-id")
        self._bad(lambda x: None, "created", issue_time=h.NOW + dt.timedelta(days=40))
        self._bad(lambda x: None, "created", issue_time=h.NOW - dt.timedelta(days=2))


class ReportJson(unittest.TestCase):
    """report.json, the report inside the encrypted ZIP."""

    def setUp(self):
        self.r = h.Report()

    def test_good(self):
        summ.check_report(self.r.s, self.r.header)

    def _bad(self, mutate, code="schema"):
        s = h.deep(self.r.s)
        mutate(s)
        with self.assertRaises(Reject) as c:
            summ.check_report(s, self.r.header)
        self.assertEqual(c.exception.code, code)

    def test_schema_rejections(self):
        cases = {
            "extra member": lambda s: s.update(extra=1),
            "no status": lambda s: s.pop("status"),
            "no files": lambda s: s.pop("files"),
            "files not entries": lambda s: s.update(files=["megler.log"]),
            "a log member": lambda s: s.update(log={}),
            "build": lambda s: s["megler"].update(build="a b"),
            "os version": lambda s: s["os"].update(version="10.0.1.2"),
            "model empty": lambda s: s["device"].update(model=""),
            "model newline": lambda s: s["device"].update(model="Lumia\n950"),
            "ram": lambda s: s["device"].update(ram_mb=12),
            "ram as text": lambda s: s["device"].update(ram_mb="3276"),
            "tier": lambda s: s.update(tier="T5"),
            "package": lambda s: s["app"].update(package="notes"),
            "app extra": lambda s: s["app"].update(icon="x"),
            "graphics": lambda s: s.update(graphics="Vulkan"),
            "flags": lambda s: s.update(flags=["Bad Flag"]),
            "flags twice": lambda s: s.update(flags=["a", "a"]),
            "status untested": lambda s: s.update(status="untested"),
            "status none for one app": lambda s: s.update(status="none"),
            "comment long": lambda s: s.update(comment="x" * 1001),
            "comment control": lambda s: s.update(comment="a\x00b"),
            "key kind": lambda s: s["device_key"].update(kind="hello"),
            "pub not base64": lambda s: s["device_key"].update(pub="%%%"),
            "sig without key": lambda s: s.update(device_key={"kind": "none"}),
            "none with more": lambda s: (s.update(device_key={"kind": "none", "pub": "AAAA"}), s.pop("sig")),
            "system-id without hash": lambda s: (s.update(device_key={"kind": "system-id"}), s.pop("sig")),
            "all with object": lambda s: s.update(kind="all"),
        }
        for what, mutate in cases.items():
            with self.subTest(what):
                self._bad(mutate, "header-mismatch" if what == "all with object" else "schema")

    def test_header_mismatch(self):
        for what, mutate in {
            "report_id": lambda s: s.update(report_id="f" * 32),
            "created": lambda s: s.update(created="2026-12-01T10:00:01Z"),
            "version": lambda s: s["megler"].update(version="0.1.0.845"),
            "arch": lambda s: s["megler"].update(arch="ARM64"),
        }.items():
            with self.subTest(what):
                self._bad(mutate, "header-mismatch")

    def test_all_kind(self):
        r = h.Report(mutate=lambda s: s.update(kind="all", app=["com.example.notes", "com.example.chat"]))
        summ.check_report(r.s, r.header)
        self.assertEqual(r.header["kind"], "all")

    def test_all_kind_asks_no_status(self):
        r = h.Report(mutate=lambda s: s.update(kind="all", app=["com.example.notes"], status="none"))
        summ.check_report(r.s, r.header)


class Parts(unittest.TestCase):
    def test_split_and_assemble(self):
        blob = bytes(range(256)) * 400  # 102400 bytes: 3 parts
        parts = summ.split_blob(blob)
        self.assertEqual(len(parts), 3)
        self.assertTrue(all(len(p) <= config.MAX_COMMENT_CHARS for p in parts))
        comments = [(config.BOT_LOGIN, p) for p in reversed(parts)]
        self.assertEqual(summ.assemble(comments, 3), blob)
        self.assertIsNone(summ.assemble(comments[:2], 3))

    def test_others_and_line_breaks(self):
        blob = b"x" * 100
        p = summ.split_blob(blob)[0]
        head, b64 = p.split("\n", 1)
        wrapped = head + "\n" + "\n".join(b64[i:i + 76] for i in range(0, len(b64), 76))
        comments = [("someone", "part 1/1\nAAAA"), (config.BOT_LOGIN, "nice app"), (config.BOT_LOGIN, wrapped)]
        self.assertEqual(summ.assemble(comments, 1), blob)

    def test_bad_parts(self):
        for comments, parts, code in (
                ([(config.BOT_LOGIN, "part 1/2\nAAAA"), (config.BOT_LOGIN, "part 2/2\nAAAA")], 2, "parts-format"),
                ([(config.BOT_LOGIN, "part 1/1\nAA=A")], 1, "parts-format"),
                ([(config.BOT_LOGIN, "part 1/3\nAAAA")], 1, "parts-format"),
                ([(config.BOT_LOGIN, "part 1/1\nAAAA"), (config.BOT_LOGIN, "part 1/1\nBBBB")], 1, "parts-conflict")):
            with self.subTest(comments=comments):
                with self.assertRaises(Reject) as c:
                    summ.assemble(comments, parts)
                self.assertEqual(c.exception.code, code)


class Envelope(unittest.TestCase):
    def test_round_trip(self):
        blob = envelope.encrypt(b"hello zip", h.PROJECT.public_key())
        self.assertEqual(struct.unpack(">H", blob[:2])[0], 384)
        self.assertEqual(len(blob), 2 + 384 + 12 + 9 + 16)
        self.assertEqual(envelope.decrypt(blob, h.PROJECT), b"hello zip")

    def test_wrong_key_tamper_endianness(self):
        blob = envelope.encrypt(b"hello zip", h.PROJECT.public_key())
        other = rsa.generate_private_key(public_exponent=65537, key_size=3072)
        cases = {
            "other key": (blob, other, "decrypt"),
            "tampered": (blob[:-1] + bytes([blob[-1] ^ 1]), h.PROJECT, "decrypt"),
            "little-endian": (struct.pack("<H", 384) + blob[2:], h.PROJECT, "envelope"),
            "short": (blob[:100], h.PROJECT, "envelope"),
        }
        for what, (b, key, code) in cases.items():
            with self.subTest(what):
                with self.assertRaises(Reject) as c:
                    envelope.decrypt(b, key)
                self.assertEqual(c.exception.code, code)
        with self.assertRaises(Reject) as c:
            envelope.decrypt(struct.pack("<H", 384) + blob[2:], h.PROJECT)
        self.assertIn("little-endian", c.exception.detail)

    def test_bcrypt_blob(self):
        b = envelope.bcrypt_public_blob(h.PROJECT.public_key())
        magic, bits, ne, nm, p1, p2 = struct.unpack_from("<6I", b)
        self.assertEqual((magic, bits, ne, nm, p1, p2), (0x31415352, 3072, 3, 384, 0, 0))
        self.assertEqual(int.from_bytes(b[24 + 3:], "big"), h.PROJECT.public_key().public_numbers().n)
        self.assertEqual(base64.b64decode(h.fixture("keys", "TEST-ONLY-project-key.public.bcrypt.b64")), b)


class Archive(unittest.TestCase):
    def report(self, files):
        r = h.base_report()
        r["files"] = archive.files_list(files)
        r["device_key"] = {"kind": "none"}
        return r

    def test_round_trip(self):
        files = h.sample_files()
        r = self.report(files)
        got_files, got_report = archive.read(archive.build(files, r), "app")
        self.assertEqual(got_files, dict(files))
        self.assertEqual(got_report, r)

    def _zip(self, entries):
        out = io.BytesIO()
        with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
            for n, d in entries:
                z.writestr(n, d)
        return out.getvalue()

    def test_rejections(self):
        log = b"10:00:00.000 I x\n"
        good = [("megler.log", log)]
        rep = lambda files: canonical.dumps(self.report(files))
        cases = {
            "not a zip": (b"PK nonsense", "zip"),
            "no report.json": (self._zip(good), "report-json"),
            "report.json not JSON": (self._zip(good + [("report.json", b"{nope")]), "report-json"),
            "report.json a list": (self._zip(good + [("report.json", b"[]")]), "report-json"),
            "unlisted file": (self._zip(good + [("x.log", log), ("report.json", rep(good))]), "manifest"),
            "wrong hash": (self._zip([("megler.log", log + b"!"), ("report.json", rep(good))]), "manifest"),
            "listed, not there": (self._zip([("report.json", rep(good))]), "manifest"),
            "bad name": (self._zip([("../x.log", log), ("report.json", rep([("../x.log", log)]))]), "zip"),
            "exe": (self._zip([("a.exe", log), ("report.json", rep([("a.exe", log)]))]), "zip"),
            "folder in app": (self._zip([("A/megler.log", log), ("report.json", rep([("A/megler.log", log)]))]), "zip"),
            "two of a name": (self._zip(good + good + [("report.json", rep(good))]), "zip"),
        }
        for what, (data, code) in cases.items():
            with self.subTest(what):
                with self.assertRaises(Reject) as c:
                    archive.read(data, "app")
                self.assertEqual(c.exception.code, code)

    def test_size_limits(self):
        big = b"0" * (config.MAX_FILE + 1)
        data = self._zip([("megler.log", big), ("report.json", canonical.dumps(self.report([("megler.log", big)])))])
        with self.assertRaises(Reject) as c:
            archive.read(data, "app")
        self.assertEqual(c.exception.code, "zip")


class Fixtures(unittest.TestCase):
    """shared/fixtures holds together: what Megler's side is checked against must itself be right."""

    def _check(self, name):
        header = json.loads(h.fixture(name, "header.json"))
        body = h.fixture(name, "body.md").decode("utf-8")
        self.assertEqual(summ.parse_body(body), header)
        self.assertEqual(body, summ.issue_body(header) + "\n")
        title = h.fixture(name, "title.txt").decode("utf-8").strip()
        summ.check_header(header, summ.parse_title(title), h.NOW)
        parts = [h.fixture(name, f"part-{i}.txt").decode("utf-8") for i in range(1, header["log"]["parts"] + 1)]
        blob = summ.assemble([(config.BOT_LOGIN, p) for p in parts], header["log"]["parts"])
        self.assertEqual(hashlib.sha256(blob).hexdigest(), header["log"]["ct_sha256"])
        plain = envelope.decrypt(blob, h.PROJECT)
        self.assertEqual(plain, h.fixture(name, "plaintext.zip"))
        files, report = archive.read(plain, header["kind"])
        with zipfile.ZipFile(io.BytesIO(plain)) as z:
            self.assertEqual(z.read("report.json"), h.fixture(name, "report.json"))
        self.assertEqual(canonical.dumps(report), h.fixture(name, "report.json"))
        summ.check_report(report, header)
        self.assertEqual(canonical.signed_bytes(report), h.fixture(name, "signed-bytes.json"))
        kat = json.loads(h.fixture(name, "known-answers.json"))
        gcm = AESGCM(bytes.fromhex(kat["aes_key_hex"])).encrypt(bytes.fromhex(kat["nonce_hex"]), plain, None)
        self.assertEqual(hashlib.sha256(gcm).hexdigest(), kat["gcm_ciphertext_and_tag_sha256"])
        self.assertEqual(blob[2 + 384:], bytes.fromhex(kat["nonce_hex"]) + gcm)
        return report

    def test_report_app(self):
        r = self._check("report-app")
        h.DEVICE.public_key().verify(base64.b64decode(r["sig"]), h.fixture("report-app", "signed-bytes.json"),
                                     padding.PKCS1v15(), hashes.SHA256())

    def test_report_all(self):
        self._check("report-all")
        self.assertEqual(json.loads(h.fixture("report-all", "header.json"))["log"]["parts"], 3)


if __name__ == "__main__":
    unittest.main()
