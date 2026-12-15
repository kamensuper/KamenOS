"""Host-only controls, never CPU evidence. No PE, guest, or real display needed."""
from contextlib import redirect_stdout
import io
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import check
import gecko
import page
import tracecheck as t

F = SimpleNamespace(base=0x190000000, proc=0x190042020)
H = 0x21000001
SP = 0x70008


def cpu(pc, sp=SP, a=0, b=0, c=0, d=0, ret=0):
    return dict(RIP=pc, RSP=sp, RCX=a, RDX=b, R8=c, R9=d, RAX=ret, CR3=4096)


def states():
    """Invented state dictionaries for testing the reducer only, not a trace."""
    return [cpu(t.START), cpu(t.CALLEE, SP-48), cpu(t.CALL, SP+8),
            cpu(t.MAIN, SP, 4, 12, 16), cpu(t.ENV_RETURN, SP-0xBD8),
            cpu(F.base+t.DLL, SP, F.base, 1), cpu(F.base+t.DLL+28, SP-40),
            cpu(F.base+t.INIT, SP-48), cpu(F.base+t.XRE, SP, 24),
            cpu(F.base+t.XRE+19, SP-56)]


def callbacks():
    def event(msg, wp=0, lp=0):
        return cpu(F.proc, SP, H, msg, wp, lp)

    return [cpu(t.CREATE, SP+48),
            event(0x81, lp=t.SCRATCH), cpu(t.GATE, SP+8, ret=1),
            event(1, lp=t.SCRATCH), cpu(t.GATE, SP+8),
            cpu(t.CREATE+7, SP+48, ret=H),
            event(5, lp=(400 << 16) | 640), event(24, 1), event(15),
            cpu(t.BEGIN, SP-112, H, 64), cpu(t.BEGIN+7, SP-112, ret=6),
            cpu(t.END, SP-112, H, 64), cpu(t.END+7, SP-112, ret=1),
            event(0x100, 65), event(2), cpu(t.GATE, SP+8), event(0x82), cpu(t.GATE, SP+8)]


class Gate(unittest.TestCase):
    def proof(self, rows):
        return t.evidence(rows, F)[0]

    def test_startup_is_not_main_and_main_is_not_xul(self):
        for count in range(6):
            with self.subTest(count=count):
                p = self.proof(states()[:count])
                self.assertEqual(p["firefox_exe"], count >= 2)
                self.assertEqual(p["launcher_main"], count >= 5)
                self.assertFalse(p["xul_mapped"] or p["xul_executed"] or p["firefox_window"])

    def test_translation_or_before_state_is_not_execution(self):
        for count in (6, 7):
            p = self.proof(states()[:count])
            self.assertTrue(p["xul_mapped"])
            self.assertFalse(p["xul_executed"])

    def test_dll_execution_is_not_bootstrap(self):
        p = self.proof(states()[:8] + callbacks())
        self.assertTrue(p["xul_executed"])
        self.assertFalse(p["xre_get_bootstrap"] or p["firefox_window"])

    def test_wrong_abi_or_stack(self):
        for i, key in ((1, "RSP"), (4, "RSP"), (5, "RCX"), (5, "RDX"),
                       (6, "RSP"), (7, "RSP"), (9, "RSP")):
            rows = states()
            rows[i][key] += 1
            with self.subTest(i=i, key=key), self.assertRaises(ValueError):
                self.proof(rows)

    def test_visible_paint_and_close_distinct(self):
        p, h, win = t.evidence(states()+callbacks()[:-1], F)
        self.assertEqual(h, H)
        self.assertTrue(p["firefox_window"])
        self.assertFalse(p["window_closed"])
        self.assertEqual(win["keys"], [(13, "a")])
        self.assertTrue(self.proof(states()+callbacks())["window_closed"])

    def test_reject_cancelled_hidden_wrong_owner_or_failed_paint(self):
        for i, key, wrong in ((1, "R9", 0), (1, "RIP", F.proc+1), (2, "RAX", 0),
                              (3, "RCX", H+1), (4, "RAX", 0xFFFFFFFF), (5, "RAX", H+1),
                              (6, "R9", 0), (7, "R8", 0), (8, "RDX", 1), (9, "RCX", H+1),
                              (10, "RAX", 0), (11, "RDX", 15), (12, "RAX", 0)):
            callbacks_ = callbacks()
            callbacks_[i][key] = wrong
            with self.subTest(i=i):
                self.assertFalse(self.proof(states()+callbacks_)["firefox_window"])

    def test_gui_lab_or_missing_callback_does_not_count(self):
        self.assertFalse(self.proof(callbacks())["firefox_window"])
        for n in range(13):
            with self.subTest(n=n):
                self.assertFalse(self.proof(states()+callbacks()[:n])["firefox_window"])

    def test_hidden_or_destroying_window_not_live(self):
        for event in (cpu(F.proc, SP, H, 5, 1, 0), cpu(F.proc, SP, H, 24, 0, 0)):
            p = self.proof(states()+callbacks()[:13]+[event])
            self.assertTrue(p["firefox_window"])
            self.assertFalse(p["window_visible"])
        self.assertFalse(self.proof(states()+callbacks()[:-1])["window_visible"])

    def test_parser_rejects_unbound_or_torn_cpu_samples(self):
        # Deliberately non-QEMU strings, decoded by a test-only lambda.
        sample = b"RAX=test\nEFER=test\n"
        start = b"IN: \n0x401000:  01 02  host\n"
        stub = SimpleNamespace(verify=lambda addr, data: self.assertEqual(data, b"\x01\x02"))
        decode = lambda _: cpu(t.SMOKE)
        self.assertEqual(t.frames(start+sample*6, stub, decode), [])
        for bad in (sample*6, start+sample*5, start+sample*6+b"RAX=broken\n",
                    start+sample*6+b"IN: \n0x401000:  10  host\n0x401004:  02  host\n"+sample):
            with self.assertRaises(ValueError):
                t.frames(bad, stub, decode)
        with self.assertRaises(ValueError):
            t.frames(start+sample*6, stub, lambda _: cpu(t.START))

    def test_no_display_read_before_verified_live_window(self):
        partial = self.proof(states())
        # No monitor attached. Any attempted QMP call would fail this control.
        for change in ({}, {"firefox_window": True, "window_closed": True},
                       {"firefox_window": True, "launcher_main": False},
                       {"firefox_window": True, "xre_get_bootstrap": False}):
            with self.assertRaises(ValueError):
                gecko.sample(None, {**partial, **change}, "0"*32)


class Page(unittest.TestCase):
    seed = "00112233445566778899aabbccddeeff"
    keys = "abcohgna"

    def test_doc_and_tamper(self):
        data = page.document(self.seed)
        self.assertEqual(page.identify(data), self.seed)
        self.assertIn(b'e.isTrusted', data)
        self.assertIn(b'location.protocol==="file:"', data)
        with self.assertRaises(ValueError):
            page.identify(data+b"\n")

    def test_grid_is_seeded_and_input_dependent(self):
        def pattern(keys):
            # Byte arrays only; this writes no screenshot and renders no UI.
            w = page.WIDTH
            data = bytearray(page.ANCHOR*page.BAND + b"\0"*(w*w*3))
            for i, pixel in enumerate(page.cells(self.seed, keys)):
                for y in range(page.STEP):
                    pos = (page.BAND + i//8*20+y)*w + i%8*20
                    data[pos*3:pos*3+60] = pixel * page.STEP
            return data

        def match(buf, seed, keys):
            return page.locate(buf, 160, 166, seed, keys)

        before, after = pattern(""), pattern(self.keys)
        self.assertEqual(match(before, self.seed, ""), (0, 0))
        self.assertEqual(match(after, self.seed, self.keys), (0, 0))
        self.assertIsNone(match(before, self.seed, self.keys))
        self.assertIsNone(match(after, "f"*32, self.keys))
        self.assertIsNone(match(after, self.seed, self.keys[::-1]))
        self.assertIsNone(page.locate(after*2, 160, 332, self.seed, self.keys))
        after[5] ^= 1
        self.assertIsNone(match(after, self.seed, self.keys))


class Runner(unittest.TestCase):
    def test_no_network_or_persistent_disk(self):
        for uefi in (None, Path(__file__)):
            cli = check.command(Path(__file__), "cpu", "filter", uefi)
            self.assertEqual(cli[cli.index("-nic")+1], "none")
            self.assertEqual(cli[cli.index("-qmp")+1], "stdio")
            self.assertIn("media=cdrom,format=raw,readonly=on", cli[cli.index("-drive")+1])
            self.assertEqual(cli.count("-drive"), 3 if uefi else 1)
            self.assertFalse({"-net", "-netdev", "-virtfs", "-hda", "-snapshot"} & set(cli))

    def test_diagnostics_use_fixed_labels_and_no_private_values(self):
        before = ["cmdline:", "KWIN-EXE: application slot=0 refused=242 calls=608"]
        after = ["cmdline:", "KWIN-EXE: application slot=0 refused=3c5 calls=private RIP=private"]
        mismatch = check.first_mismatch(before, after)
        self.assertEqual(mismatch["row"], 2)
        self.assertEqual(mismatch["expected"]["refusal"], "GetProcAddress")
        self.assertEqual(mismatch["observed"]["refusal"], "IsWow64Process")
        self.assertEqual(mismatch["changed_fields"], ["calls", "refused"])
        self.assertNotIn("private", json.dumps(mismatch))
        after[1] = "private"
        self.assertEqual(check.first_mismatch(before, after)["observed"], {"case": "unknown"})
        self.assertEqual(check.first_mismatch(before, [])["observed"], {"case": "absent"})
        self.assertIsNone(check.first_mismatch(before, before))
        self.assertNotIn("SECRET_RAW", check.failure(ValueError("ABI mismatch RIP=SECRET_RAW")))

    def test_missing_image_never_becomes_a_pass(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)/"run"
            argv = ["check.py", "--iso", tmp+"/missing", "--release", tmp,
                    "--inputs", tmp, "--out", str(out)]
            with patch("sys.argv", argv), patch("sys.path", list(__import__("sys").path)), \
                    redirect_stdout(io.StringIO()):
                self.assertEqual(check.main(), 2)
            self.assertEqual(sorted(p.name for p in out.iterdir()), ["bios-on.json", "uefi-on.json"])
            for p in out.iterdir():
                r = json.loads(p.read_bytes())
                self.assertFalse(r["boot_attempted"] or r["verified"] or r["friday_demo"])
                self.assertIsNone(r["firefox_exe"])


if __name__ == "__main__":
    unittest.main()
