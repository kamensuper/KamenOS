#!/usr/bin/env python3
"""Unit-test the process-services acceptance checker; not a boot transcript."""
from pathlib import Path
import tempfile
import unittest

import verify_process as lab
from verify_process import gui, service
from test_viewer import transcript


def process_lines(entry):
    source = transcript(entry)
    if entry in (1, 3):
        last = source.index(gui.DLL_LINES[-1]) + 1
        source[last:last] = service.LIFE + service.MEM
        source[1] = 'cmdline: "' + lab.TOKENS[entry] + '"'
    return source


def check(lines, entry=1):
    raw = ''.join('[   0.001] ' + i + '\r\n' for i in lines).encode('ascii')
    return lab.process_checks(raw, entry, False)


class ProcessAcceptance(unittest.TestCase):
    def test_examples(self):
        for i in lab.NAMES:
            with self.subTest(entry=i):
                lines = process_lines(i)
                result = check(lines, i)
                self.assertEqual('memory_services' in result, i in (1, 3))
                self.assertEqual('lifecycle_services' in result, i in (1, 3))
                self.assertRaises(ValueError, check, lines + service.MEM, i)
                for other in lab.NAMES:
                    if i != other:
                        self.assertRaises(ValueError, check, lines, other)

    def test_missing_repeated_or_moved_markers(self):
        good = process_lines(1)
        for marker in service.LIFE + service.MEM:
            i = good.index(marker)
            with self.subTest(marker=marker):
                self.assertRaises(ValueError, check, good[:i] + good[i+1:])
                self.assertRaises(ValueError, check, good[:i] + [marker] + good[i:])
                self.assertRaises(ValueError, check, good[:i-1] + [marker, good[i-1]] + good[i+1:])

    def test_reject_subtle_regressions(self):
        for a, b in [('exe=0', 'exe=1'), ('trace=BCXcb', 'trace=BCXbc'),
                     ('forwarded=1', 'forwarded=0'), ('tls-live=0', 'tls-live=1'),
                     ('callbacks=4', 'callbacks=3'), ('mask=f01ff', 'mask=d01ff'),
                     ('cr2=40001000', 'cr2=40002000'), ('reclaimed=1', 'reclaimed=0'),
                     ('err=4', 'err=7'), ('vec=14', 'vec=13'), ('cpl=3', 'cpl=0'),
                     ('rc=1', 'rc=0'), ('pass=6 fail=0', 'pass=5 fail=1')]:
            with self.subTest(mutation=b):
                self.assertRaises(ValueError, check, [s.replace(a, b) for s in process_lines(1)])

    def test_exact_payloads(self):
        root = Path(__file__).resolve().parents[1]
        images = {name: (root / ('memory' if name == 'MemoryTest.exe' else 'lifecycle') /
                         'fixtures' / name).read_bytes() for name in service.IMAGES}
        data = b''.join(images.values())
        with tempfile.TemporaryDirectory() as work:
            scratch = Path(work) / 'payloads.bin'
            scratch.write_bytes(data)
            found = service.extra_inventory(scratch)
            lab.exact_payloads(scratch, found, service.IMAGES)
            scratch.write_bytes(data.replace(images['reject/chain.dll'], images['chain.dll']))
            self.assertRaises(ValueError, lab.exact_payloads, scratch, found, service.IMAGES)
            self.assertRaises(ValueError, service.extra_inventory, scratch)


if __name__ == '__main__':
    unittest.main()
