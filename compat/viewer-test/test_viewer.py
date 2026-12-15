#!/usr/bin/env python3
"""Viewer acceptance gate regressions. Synthetic inputs are not boot evidence."""
import hashlib
from pathlib import Path
import tempfile
import unittest

from PIL import Image

import boot_viewer as lab
from boot_viewer import gui, oracle, EVENTS
from check_serial import SUITE, PROTECTIONS
from verify_viewer import payloads

START = 'KamenOS 1.0 starting, firmware: legacy BIOS'
ROOT = 'falsfs: mounted "kamenos-root" from ram0, 10 blocks free'
DESK = 'desktop: started at 1024x768, theme "Granite"'
EXIT = 'KWIN-GUI: exit rc=0 cpl=3 code=42 vec=128 err=0 rip=600000c9 cr2=0 calls=329'
LIFE = 'KWIN-GUI: lifecycle depth=0 peak=1 cancelled=0'
COUNTS = ('KWIN-GUI: counts create=1 show=1 paint=5 input=7 close=1 dispatch=27 '
          'rejected=0 dropped=0')


def transcript(entry):
    lines = [START, 'cmdline: "' + lab.TOKENS[entry] + '"']
    if entry != 2:
        lines.extend([*SUITE, *PROTECTIONS])
    if entry in (1, 3):
        lines.extend(gui.DLL_LINES)
    lines.extend([ROOT, DESK])
    if entry in (1, 4, 5):
        seq = lab.signal_events(1) if entry == 5 else EVENTS
        lines.extend([gui.STARTED, *(gui.STDOUT + e for e in seq), EXIT, LIFE, COUNTS])
    return lines + [gui.SHUTDOWN]


def check(lines, entry=1, fw=False, cycles=1):
    raw = ''.join('[   0.001] ' + i + '\r\n' for i in lines).encode('ascii')
    return lab.serial_checks(raw, entry, fw, cycles)


class ViewerProtocol(unittest.TestCase):
    def test_all_entries(self):
        for i in lab.NAMES:
            with self.subTest(entry=i):
                lines = transcript(i)
                self.assertTrue(check(lines, i)['shutdown'])
                self.assertRaises(ValueError, check, lines, i, True)
                other = [s.replace('legacy BIOS', 'UEFI') for s in lines]
                self.assertTrue(check(other, i, True)['shutdown'])
                self.assertRaises(ValueError, check, lines + ['KWIN-LIFE: begin'], i)
                for j in lab.NAMES:
                    if i != j:
                        self.assertRaises(ValueError, check, lines, j)
        self.assertRaises(ValueError, check, transcript(5), 5, False, 2)

    def test_missing_and_duplicate(self):
        good = transcript(1)
        for i, marker in enumerate(good):
            with self.subTest(marker=marker):
                self.assertRaises(ValueError, check, good[:i] + good[i+1:])
                if marker != ROOT:
                    self.assertRaises(ValueError, check, good[:i] + [marker] + good[i:])

    def test_order_and_isolation(self):
        good = transcript(1)
        for x, y in [(LIFE, COUNTS), (EXIT, LIFE), (DESK, gui.STARTED),
                     (gui.DLL_LINES[-1], DESK), (gui.STDOUT + EVENTS[1], gui.STDOUT + EVENTS[2])]:
            i, j = good.index(x), good.index(y)
            reordered = good.copy()
            reordered[i], reordered[j] = reordered[j], reordered[i]
            self.assertRaises(ValueError, check, reordered)
        self.assertRaises(ValueError, check, transcript(2) + [gui.STARTED], 2)
        self.assertRaises(ValueError, check, transcript(4) + gui.DLL_LINES, 4)
        self.assertRaises(ValueError, check, transcript(1) + ['CPU exception 13'])

    def test_reject_bad_callbacks_or_exit(self):
        for entry in (1, 4, 5):
            for a, b in [('peak=1', 'peak=0'), ('peak=1', 'peak=33'), ('depth=0', 'depth=1'),
                         ('cancelled=0', 'cancelled=1'), ('cpl=3', 'cpl=0'),
                         ('code=42', 'code=0'), ('err=0', 'err=1'), ('rejected=0', 'rejected=1'),
                         ('dropped=0', 'dropped=1'), ('input=7', 'input=0'),
                         ('paint=5', 'paint=1'), ('dispatch=27', 'dispatch=1')]:
                with self.subTest(entry=entry, mutation=b):
                    self.assertRaises(ValueError, check, [s.replace(a, b) for s in transcript(entry)], entry)


class ViewerAssets(unittest.TestCase):
    def test_original_art_and_gate(self):
        self.assertEqual({name: oracle.derive(name, oracle.STOCK) for name in oracle.STATES},
                         oracle.EXPECTED)
        self.assertEqual(sum(m['pixels'] for m in oracle.EXPECTED.values()), 1036288)
        bad = Image.new('RGB', oracle.FRAME)
        for mode in oracle.STATES:
            self.assertRaises(ValueError, oracle.verify, bad, mode)
        self.assertRaises(ValueError, oracle.verify, Image.new('RGB', (1, 1)), 'canyon')

    def test_viewer_bgr_payload(self):
        source = (lab.HERE / 'Viewer.exe').read_bytes()
        self.assertEqual((len(source), hashlib.sha256(source).hexdigest()), lab.APPS['Viewer.exe'])
        for name in oracle.SOURCE:
            with Image.open(oracle.STOCK / (name + '.bmp')) as image:
                px = image.load()
                packed = bytes(c for y in range(288) for x in range(512)
                               for c in px[x * 1280 // 512, y * 720 // 288][::-1])
            self.assertEqual(source.count(packed), 1, 'expected a single packed resource: ' + name)

    def test_exact_images(self):
        viewer, signal = lab.HERE / 'Viewer.exe', lab.DEFAULT_SIGNAL
        root = lab.HERE.parent / 'dll' / 'fixtures'
        content = b''.join(file.read_bytes() for file in
                            [viewer, signal, *(root / name for name in gui.DLL_FILES)])
        with tempfile.TemporaryDirectory() as work:
            scratch = Path(work) / 'payloads.bin'
            scratch.write_bytes(content)
            found = lab.inventory(scratch, viewer, signal)
            self.assertEqual(len(found), 5)
            payloads(scratch, found)
            self.assertRaises(ValueError, lab.inventory, scratch, signal, signal)
            scratch.write_bytes(content[:50] + bytes([content[50] ^ 1]) + content[51:])
            self.assertRaises(ValueError, payloads, scratch, found)
            self.assertRaises(ValueError, lab.inventory, scratch, viewer, signal)


if __name__ == '__main__':
    unittest.main()
