#!/usr/bin/env python3
"""Unit-test Reader gate regressions. Synthetic transcripts are not VM evidence.

Run from the full source tree: python3 -B compat/reader-test/test_reader.py
Set KAMEN_READER_ISO to the integrated ISO, if not in its default build path.
"""
from pathlib import Path
import mmap
import os
import tempfile
import unittest

from PIL import Image

import boot_reader as app
from boot_reader import fs, gui, pixels
from reader_control import sparse_copy
from test_runtime import lines as runtime_lines
from test_viewer import DESK, EXIT, LIFE

ROOT = Path(__file__).resolve().parents[2]
ISO = Path(os.environ.get('KAMEN_READER_ISO', ROOT / 'build' / 'kamenos-win64-reader.iso'))
DOCS = {f: (ROOT / 'rootfs' / 'usr' / 'share' / 'kwin' / f).read_bytes() for f in fs.HASHES}
OPEN = 'KWIN-GUI: files open=4 closed=4 reads=36 seeks=8 bytes=2538 denied=3'
COUNTS = ('KWIN-GUI: counts create=1 show=1 paint=6 input=11 close=1 dispatch=26 '
          'rejected=0 dropped=0')


def example(entry):
    source = runtime_lines(4 if entry == 6 else entry)
    if entry in (1, 6):
        source[1] = 'cmdline: "' + app.TOKENS[entry] + '"'
        source = source[:source.index(DESK)+1] + [gui.STARTED] + [
            gui.STDOUT + msg for msg in app.events(DOCS)
        ] + [EXIT.replace('calls=329', 'calls=592'), OPEN, LIFE, COUNTS, gui.SHUTDOWN]
    return source


def check(lines, entry=1):
    raw = ''.join('[   0.001] ' + i + '\r\n' for i in lines).encode('ascii')
    return app.checks(raw, entry, False, DOCS)


class ReaderAcceptance(unittest.TestCase):
    def test_examples(self):
        for i in app.NAMES:
            with self.subTest(entry=i):
                data = example(i)
                result = check(data, i)
                self.assertEqual('files' in result, i in (1, 6))
                self.assertRaises(ValueError, check, data + [OPEN], i)
                for other in app.NAMES:
                    if i != other:
                        self.assertRaises(ValueError, check, data, other)

    def test_missing_repeated_or_moved_markers(self):
        good = example(1)
        for i, marker in enumerate(good):
            if not marker.startswith('KWIN-GUI'):
                continue
            with self.subTest(marker=marker):
                self.assertRaises(ValueError, check, good[:i] + good[i+1:])
                self.assertRaises(ValueError, check, good[:i] + [marker] + good[i:])
                self.assertRaises(ValueError, check, good[:i-1] + [marker, good[i-1]] + good[i+1:])

    def test_reject_subtle_regressions(self):
        for a, b in [('READER-GUARD', 'READER-FAIL-102'), ('READER-RELOAD', 'READER-NOTES-1'),
                     ('fnv=d245c35f', 'fnv=82fccd90'), ('bytes=710 ', 'bytes=711 '),
                     ('open=4', 'open=3'), ('closed=4', 'closed=3'), ('reads=36', 'reads=35'),
                     ('seeks=8', 'seeks=7'), ('bytes=2538', 'bytes=2537'), ('denied=3', 'denied=2'),
                     ('peak=1', 'peak=0'), ('paint=6', 'paint=5'), ('cpl=3', 'cpl=0'),
                     ('code=42', 'code=0'), ('cancelled=0', 'cancelled=1')]:
            with self.subTest(mutation=b):
                self.assertRaises(ValueError, check, [s.replace(a, b) for s in example(6)], 6)

    def test_actual_payloads(self):
        docs, records, app_record, ref = app.inspect_reader(ISO)
        self.assertEqual(docs, DOCS)
        self.assertEqual(app_record['sha256'], fs.sha((app.HERE / 'Reader.exe').read_bytes()))
        self.assertEqual(records['/usr/share/kwin/guide.txt']['fnv'], '5d11dcbc')
        self.assertEqual(records['/usr/share/kwin/notes.txt']['fnv'], 'd245c35f')
        self.assertEqual(ref['guide'], ref['back'])
        self.assertEqual(ref['notes'], ref['home'])
        self.assertEqual(ref['notes']['sha256'], ref['reload']['sha256'])
        self.assertNotEqual(ref['notes']['status_sha256'], ref['reload']['status_sha256'])
        self.assertNotEqual(ref['notes']['sha256'], ref['page2']['sha256'])
        self.assertEqual(sum(r['pixels'] for r in ref.values()), 898560)
        self.assertRaises(ValueError, pixels.verify, Image.new('RGB', (1024, 768)), 'guide', ref)
        self.assertRaises(ValueError, app.inspect_reader, ISO, True)
        with ISO.open('rb') as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as disc:
            root = fs.RootFS(disc)
            for path in ('/usr/share/kwin/../guide.txt', '/usr/share/kwin/missing.txt', '/usr/share/kwin'):
                self.assertRaises(ValueError, root.lookup, path)

    def test_control_is_private_and_byte_limited(self):
        with tempfile.TemporaryDirectory() as work:
            a = Path(work) / 'source'
            b = Path(work) / 'control'
            a.write_bytes(bytes(65536) + DOCS['notes.txt'] + bytes(65536))
            at = a.read_bytes().index(b'Then the ridge')
            original, changed = sparse_copy(a, b, at)
            self.assertNotEqual(original, changed)
            self.assertEqual(fs.sha(a.read_bytes()), original)
            self.assertEqual(fs.sha(b.read_bytes()), changed)
            self.assertEqual(fs.sha(b.read_bytes()[65536:-65536]), fs.CONTROL_HASH)
            self.assertRaises(FileExistsError, sparse_copy, a, b, at)


if __name__ == '__main__':
    unittest.main()
