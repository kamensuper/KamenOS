#!/usr/bin/env python3
"""Unit-test the GUI acceptance gates. Synthetic transcripts are not boot evidence."""
import struct
import unittest
from pathlib import Path

from boot_gui import STARTED, STDOUT, SHUTDOWN, serial_checks, DLL_LINES, DLL_FILES, dll_files
from check_serial import SUITE, PROTECTIONS
from embed import validate, IMPORTS

BASE = ['KamenOS 1.0 starting, firmware: legacy BIOS',
        *SUITE, *PROTECTIONS, 'falsfs: mounted "kamenos-root" from ram0, 10 blocks free',
        'desktop: started at 1024x768, theme "Granite"']
APP = ['STARTUP-OK', 'WINDOW-OPEN', 'PAINT-READY', 'CLICK', 'PAINT-CHANGED',
       'SPACE', 'PAINT-CHANGED', 'CLOSE', 'DESTROY', 'QUIT']
EX = 'KWIN-GUI: exit rc=0 cpl=3 code=42 vec=128 err=0 rip=600000c9 cr2=0 calls=204'
REPORT = ('KWIN-GUI: counts create=1 show=1 paint=3 input=4 close=1 dispatch=14 '
          'rejected=0 dropped=0')
GOOD = [*BASE, STARTED, *(STDOUT + i for i in APP), EX, REPORT, SHUTDOWN]
NORMAL = [BASE[0], BASE[-2], BASE[-1], SHUTDOWN]


def check(lines, normal=False, cycles=1, uefi=False, **extra):
    data = ''.join('[   0.001] ' + i + '\r\n' for i in lines).encode('ascii')
    return serial_checks(data, normal=normal, cycles=cycles, uefi=uefi, **extra)


class GuiProtocol(unittest.TestCase):
    def test_examples(self):
        self.assertEqual(check(GOOD)['exit_code'], 42)
        self.assertFalse(check(NORMAL, normal=True)['gui'])
        early = [s.replace('code=42', 'code=0') for s in GOOD
                 if s not in (STDOUT + 'CLICK', STDOUT + 'SPACE', STDOUT + 'PAINT-CHANGED')]
        self.assertEqual(check(early, cycles=0)['exit_code'], 0)
        self.assertRaises(ValueError, check, early)
        self.assertRaises(ValueError, check, GOOD, normal=True)
        self.assertRaises(ValueError, check, GOOD, uefi=True)
        self.assertRaises(ValueError, check, NORMAL + [STARTED], normal=True)
        self.assertRaises(ValueError, check, NORMAL + [SUITE[0]], normal=True)

    def test_missing_and_duplicate_events(self):
        for i in range(len(GOOD)):
            with self.subTest(line=i):
                self.assertRaises(ValueError, check, GOOD[:i] + GOOD[i + 1:])
                if 'mounted' not in GOOD[i]:
                    self.assertRaises(ValueError, check, GOOD[:i] + [GOOD[i]] + GOOD[i:])

    def test_false_positives(self):
        for a, b in [('code=42', 'code=0'), ('cpl=3', 'cpl=0'), ('rc=0', 'rc=1'),
                     ('vec=128', 'vec=6'), ('paint=3', 'paint=1'), ('rejected=0', 'rejected=1'),
                     ('dropped=0', 'dropped=1'), ('close=1', 'close=0'), ('dispatch=14', 'dispatch=0'),
                     ('CLICK', 'SPACE'), ('PAINT-CHANGED', 'FAIL-104'), ('ram0', 'disk0')]:
            with self.subTest(a=a):
                self.assertRaises(ValueError, check, [s.replace(a, b) for s in GOOD])
        self.assertRaises(ValueError, check, GOOD + ['PANIC: test failure'])
        self.assertRaises(ValueError, check, GOOD + ['KWIN-GUI: unsupported import'])


class DllProtocol(unittest.TestCase):
    @staticmethod
    def transcript(standalone=False):
        cmd = 'cmdline: "kwin-probe kwin-protect kwin-dll' + ('' if standalone else ' kwin-gui') + '"'
        extra = [SHUTDOWN] if standalone else GOOD[len(BASE):]
        return [BASE[0], cmd, *BASE[1:-2], *DLL_LINES, *BASE[-2:], *extra]

    def test_examples(self):
        combined, alone = self.transcript(), self.transcript(True)
        self.assertTrue(check(combined, dll=True)['gui'])
        self.assertFalse(check(alone, dll_only=True)['gui'])
        self.assertRaises(ValueError, check, combined)
        self.assertRaises(ValueError, check, combined, dll_only=True)
        self.assertRaises(ValueError, check, alone, dll=True)
        self.assertRaises(ValueError, check, GOOD, dll=True)
        self.assertRaises(ValueError, check, NORMAL + DLL_LINES, normal=True, dll=True)

    def test_strict_dll_events(self):
        original = self.transcript()
        for event in DLL_LINES:
            i = original.index(event)
            with self.subTest(event=event):
                self.assertRaises(ValueError, check, original[:i] + original[i+1:], dll=True)
                self.assertRaises(ValueError, check, original[:i] + [event] + original[i:], dll=True)
        for a, b in [('apis=fff', 'apis=ff0'), ('by-ordinal=1', 'by-ordinal=0'),
                     ('pointer=181003000', 'pointer=180003000'), ('exit=42', 'exit=1'),
                     ('pass=2 fail=0', 'pass=1 fail=1')]:
            self.assertRaises(ValueError, check, [s.replace(a, b) for s in original], dll=True)
        reordered = [s for s in original if s not in DLL_LINES] + DLL_LINES
        self.assertRaises(ValueError, check, reordered, dll=True)

    def test_exact_images(self):
        root = Path(__file__).resolve().parents[1] / 'dll' / 'fixtures'
        content = b''.join((root / name).read_bytes() for name in DLL_FILES)
        self.assertEqual(len(dll_files(content)), 3)
        self.assertRaises(ValueError, dll_files, content[:-1])
        self.assertRaises(ValueError, dll_files, content.replace(b'MZ', b'XX'))


class GuiImage(unittest.TestCase):
    data = Path(__file__).with_name('Signal.exe').read_bytes()

    def test_exact_imports(self):
        self.assertEqual(validate(self.data), IMPORTS)
        self.assertEqual(sum(map(len, IMPORTS.values())), 34)

    def test_bad_image(self):
        self.assertRaises(ValueError, validate, self.data[:512])
        self.assertRaises(ValueError, validate, self.data.replace(b'GetMessageW', b'GetMessageA'))
        self.assertRaises(ValueError, validate, self.data.replace(b'GDI32.dll', b'GDI83.dll'))
        pe = struct.unpack_from('<I', self.data, 60)[0]
        bad = bytearray(self.data)
        struct.pack_into('<H', bad, pe + 24 + 68, 3)  # Console, not GUI.
        self.assertRaises(ValueError, validate, bad)
        bad = bytearray(self.data)
        first = pe + 24 + struct.unpack_from('<H', bad, pe + 20)[0]
        bad[first + 39] |= 0x80  # A code section cannot be writable.
        self.assertRaises(ValueError, validate, bad)


if __name__ == '__main__':
    unittest.main()
