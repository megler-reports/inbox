import json
import struct
import unittest

from tests import helpers as h
from worker import logcheck, maps
from worker.errors import Reject

INDEX = maps.Index(json.loads(h.fixture("maps", "0.1.0.844", "arm.json")))


def map_check(version, arch, module, offset, code):
    if (version, arch) != ("0.1.0.844", "arm"):
        return None
    return INDEX.inside(module, offset, code)


class LogCheck(unittest.TestCase):
    def setUp(self):
        self.s = h.base_summary()

    def files(self, transform=None):
        return dict(h.change_log(transform) if transform else h.sample_files())

    def reject(self, files, code, mutate=None):
        s = h.deep(self.s)
        if mutate:
            mutate(s)
        with self.assertRaises(Reject) as c:
            logcheck.check(files, s, map_check)
        self.assertEqual(c.exception.code, code, c.exception.detail)

    def test_good(self):
        f = logcheck.check(self.files(), self.s, map_check)
        self.assertEqual(f.notes, [])
        self.assertEqual(f.offsets_checked, 6)
        self.assertEqual(f.unverified, {"device.soc"})

    def test_header(self):
        self.reject(self.files(lambda t: t.replace("Megler for Windows 10 Mobile", "Megler for Android")), "log-header")
        self.reject({"package.txt": b"x"}, "log-header")

    def test_version_arch_os(self):
        self.reject(self.files(lambda t: t.replace("0.1.0.844 (ARM", "0.1.0.845 (ARM")), "version")
        self.reject(self.files(), "version", lambda s: s["megler"].update(arch="ARM64"))
        self.reject(self.files(lambda t: t.replace("10.0.15254.603)", "10.0.15063.297)")), "version")

    def test_family(self):
        self.reject(self.files(lambda t: t.replace("(ARM, Windows.Mobile", "(ARM, Windows.Desktop")), "family")

    def test_device(self):
        self.reject(self.files(), "device", lambda s: s["device"].update(model="Lumia 950"))
        self.reject(self.files(), "device", lambda s: s["device"].update(ram_mb=2048))
        self.reject(self.files(lambda t: t.replace("I shell: phone: HP Elite", "I shell: fone: HP Elite")), "device")

    def test_app_lines(self):
        self.reject(self.files(), "app-lines", lambda s: s["app"].update(package="com.example.other"))
        for line in ("app package: opening com.example.notes\n", "session: starting app.apk (com.example.notes)"):
            with self.subTest(line=line):
                cut = self.files(lambda t: t.replace("app package: opening com.example.notes\n", "x\n")
                                 .replace("this is com.example.notes's own package", "x")
                                 .replace("session: starting app.apk (com.example.notes)", "x"))
                self.reject(cut, "app-lines")

    def test_unverified_name_and_gpu(self):
        s = h.deep(self.s)
        s["app"]["name"] = "Something Else"
        s["device"]["gpu"] = "Adreno 999"
        f = logcheck.check(self.files(), s, map_check)
        self.assertEqual(f.unverified, {"app.name", "device.gpu", "device.soc"})
        self.assertEqual(len(f.notes), 2)

    def test_graphics_mismatch_is_a_note(self):
        s = h.deep(self.s)
        s["graphics"] = "Mesa"
        f = logcheck.check(self.files(), s, map_check)
        self.assertIn("graphics", f.unverified)

    def test_timestamps(self):
        self.reject(self.files(lambda t: t.replace("10:00:04.900 W", "09:00:04.900 W")), "timestamps")
        self.reject(self.files(lambda t: "hello\n" + t), "timestamps")
        self.reject(self.files(lambda t: t.replace("10:00:04.900 W", "10:61:04.900 W")), "timestamps")
        few = "\n".join(t for t in h.fixture("sample-log", "megler.log").decode().split("\n")[:4]) + "\n"
        self.reject({"megler.log": few.encode()}, "timestamps")

    def test_midnight_and_suspension(self):
        midnight = "23:59:58.000 I shell: a\n" * 5 + "00:00:01.000 I shell: b\n" * 3
        logcheck.check_timestamps("megler.log", midnight)
        with self.assertRaises(Reject):
            logcheck.check_timestamps("megler.log", midnight.replace("23:59:58", "20:59:58"))
        resumed = "10:00:00.000 I shell: a\n" * 5 + "10:00:01.000 I shell: app: suspending\n" + \
                  "08:00:00.000 I shell: app: resuming\n" + "08:00:01.000 I shell: b\n" * 3
        logcheck.check_timestamps("megler.log", resumed)
        with self.assertRaises(Reject):
            logcheck.check_timestamps("megler.log", resumed.replace("app: suspending", "x").replace("app: resuming", "y"))

    def test_crash_offsets(self):
        self.reject(self.files(lambda t: t.replace("in Megler.exe+0x1dbe", "in Megler.exe+0x700000")), "crash-offset")
        self.reject(self.files(lambda t: t.replace("Megler.exe+0x700000", "Megler.exe+0xd00000")), "crash-offset")
        # a stack scan's value in the image's data is fine; others' modules are not checked
        logcheck.check(self.files(lambda t: t.replace("libnotes.so+0x1f2a4", "libnotes.so+0xffffffff")), self.s, map_check)

    def test_no_map_is_a_note(self):
        f = logcheck.check(self.files(), self.s, lambda *a: None)
        self.assertEqual(f.offsets_checked, 0)
        self.assertEqual(f.maps_missing, {"0.1.0.844/arm/Megler.exe"})

    def test_not_text(self):
        self.reject({"megler.log": h.fixture("sample-log", "megler.log"), "x.txt": bytes(range(128, 256)) * 10},
                    "not-text")

    def test_all_kind(self):
        s = h.deep(self.s)
        s.update(kind="all", app=["com.example.notes"])
        log = h.fixture("sample-log", "megler.log")
        files = {"Megler/megler.log": log, "MeglerApp.com.example.notes.abc/megler.log": log, "summary.txt": b"x"}
        logcheck.check(files, s, map_check)
        s["app"] = ["com.example.notes", "com.example.missing"]
        with self.assertRaises(Reject) as c:
            logcheck.check(files, s, map_check)
        self.assertEqual(c.exception.code, "app-lines")


class Maps(unittest.TestCase):
    MAP = """ Megler

 Timestamp is 6b0dd523 (Mon Nov 30 23:57:23 2026)

 Preferred load address is 00400000

 Start         Length     Name                   Class
 0001:00000000 000013e0H .text                   CODE
 0001:000013e0 00004000H .text$mn                CODE
 0002:00000000 00000484H .idata$5                DATA
 0002:00000484 00001000H .rdata                  DATA
 0003:00000000 00002000H .data                   DATA
 0004:00000000 00000800H .pdata                  DATA

  Address         Publics by Value              Rva+Base       Lib:Object

 0000:00000000       __AbsoluteZero             00000000     <absolute>
 0001:00000000       __rt_udiv                  00401000 f   LIBCMT:divide.obj
 0001:00000168       __rt_sdiv                  00401168 f   LIBCMT:divide.obj
 0002:00000000       __imp_Icmp6SendEcho2       00407000     WindowsApp:IPHLPAPI.DLL
 0003:00000a2c       g_something                00409a2c     mg_dvm_heap.obj
"""

    def test_msvc_map(self):
        m = maps.from_msvc_map(self.MAP, "Megler_9.9.9.9.map")
        self.assertEqual(m["code"], [["0x1000", "0x63e0"]])
        self.assertEqual(m["stamp"], "6b0dd523")
        # .data at 0x9000 + 0x2000, then .pdata (no public names it) after it
        self.assertEqual(m["image_end"], hex(0xb000 + 0x1000))
        ix = maps.Index(maps.index("9.9.9.9", "ARM", {"Megler.exe": m}))
        self.assertEqual(ix.arch, "arm")
        self.assertTrue(ix.inside("megler.exe", 0x1000, True))
        self.assertFalse(ix.inside("Megler.exe", 0x63e0, True))
        self.assertTrue(ix.inside("Megler.exe", 0x9100, False))
        self.assertIsNone(ix.inside("megler-core.so", 0x10, True))
        self.assertEqual(maps.path_of("9.9.9.9", "ARM"), "maps/9.9.9.9/arm.json")

    def test_64_bit_map(self):
        text = self.MAP.replace("Preferred load address is 00400000", "Preferred load address is 0000000140000000")
        text = text.replace("00401000 f", "0000000140001000 f").replace("00401168 f", "0000000140001168 f")
        m = maps.from_msvc_map(text, "x")
        self.assertEqual(m["code"], [["0x1000", "0x63e0"]])

    def test_elf(self):
        # a 64-bit little-endian ELF: one PT_LOAD at 0x10000 of 0x5000, sections .text (exec) and .data
        eh = bytearray(64)
        eh[:4] = b"\x7fELF"
        eh[4], eh[5] = 2, 1
        ph = struct.pack("<IIQQQQQQ", 1, 5, 0, 0x10000, 0x10000, 0x5000, 0x5000, 0x1000)
        sh0 = bytes(64)
        text = struct.pack("<IIQQQQIIQQ", 1, 1, 0x6, 0x11000, 0x1000, 0x2000, 0, 0, 16, 0)
        data = struct.pack("<IIQQQQIIQQ", 7, 1, 0x3, 0x13000, 0x3000, 0x800, 0, 0, 8, 0)
        phoff, shoff = 64, 64 + len(ph)
        struct.pack_into("<QQ", eh, 0x20, phoff, shoff)
        struct.pack_into("<HHHH", eh, 0x36, 56, 1, 64, 3)
        m = maps.from_elf(bytes(eh) + ph + sh0 + text + data, "megler-core.so")
        self.assertEqual(m["code"], [["0x1000", "0x3000"]])
        self.assertEqual(m["image_end"], "0x5000")


if __name__ == "__main__":
    unittest.main()
