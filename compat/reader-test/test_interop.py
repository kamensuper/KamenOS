#!/usr/bin/env python3
"""Unit-test M8 acceptance gates. The in-memory examples are not boot evidence."""
from pathlib import Path
import os
import unittest

import boot_interop as lab
from boot_interop import gui, runtime
from test_reader import example as reader_lines, DOCS, ROOT
from test_runtime import RELAY
from test_viewer import ROOT as MOUNT

ISO = Path(os.environ.get('KAMEN_INTEROP_ISO', ROOT / 'build' / 'kamenos-win64-interop.iso'))


def example(entry):
    source = reader_lines(entry)
    if entry not in (1, 3):
        return source
    source[1] = 'cmdline: "' + lab.TOKENS[entry] + '"'
    extra = lab.APISET.copy()
    for (name, result, stats), (main, worker) in zip(RELAY, lab.NATIVE_TLS):
        result = result.replace('4010a0', '40114a').replace('4010b6', '401160')
        extra.extend([f'KWIN-NATIVE-TLS: {name} pass main={main} worker={worker}',
                      f'KWIN-NATIVE: {name} pass cpl=3 {result}',
                      f'KWIN-NATIVE-STATS: {name} {stats}'])
    extra.append('KWIN-NATIVE: summary pass=5 fail=0')
    for name in ('first', 'private-page', 'repeat'):
        fault = name == 'private-page'
        sw, parent, child, n, stalls = (2, 38, 14, 96, 1) if fault else (26, 85, 61, 2304, 24)
        outcome = ('c0000005 vec=14 err=4 cr2=4b000000 rip=40132b' if fault else
                   '51 vec=0 err=0 cr2=0 rip=0')
        extra.extend([
            f'KWIN-PIPE: {name} pass cpl=3 rc=0 code=42 vec=128 rip=600000c9 calls={parent+child+1} reclaimed=1',
            f'KWIN-PIPE-SWITCH: {name} switched={sw} observed={sw} parent={parent} child={child} '
            'launch=1 inherit=2 retired=2 handles=0',
            f'KWIN-PIPE-IO: {name} sent={n} read={n} stalled={stalls} broken=2 stale=2 denied=4 '
            f'badptr=1 exit={outcome}',
        ])
    extra.append('KWIN-PIPE: summary pass=3 fail=0')
    i = source.index(MOUNT)
    return source[:i] + extra + source[i:]


def check(lines, entry=1):
    raw = ''.join('[   0.001] ' + i + '\r\n' for i in lines).encode('ascii')
    return lab.checks(raw, entry, False, DOCS)


class InteropAcceptance(unittest.TestCase):
    def test_examples(self):
        for i in lab.NAMES:
            with self.subTest(entry=i):
                data = example(i)
                result = check(data, i)
                self.assertEqual('pipes' in result, i in (1, 3))
                self.assertEqual('files' in result, i in (1, 6))
                self.assertRaises(ValueError, check, data + [lab.APISET[-1]], i)
                for other in lab.NAMES:
                    if i != other:
                        self.assertRaises(ValueError, check, data, other)

    def test_missing_repeated_or_moved_markers(self):
        good = example(1)
        for i, marker in enumerate(good):
            if not marker.startswith(('KWIN-PIPE', 'KWIN-NATIVE', 'KWIN-APISET')):
                continue
            with self.subTest(marker=marker):
                self.assertRaises(ValueError, check, good[:i] + good[i+1:])
                self.assertRaises(ValueError, check, good[:i] + [marker] + good[i:])
                self.assertRaises(ValueError, check, good[:i-1] + [marker, good[i-1]] + good[i+1:])

    def test_reject_subtle_regressions(self):
        for a, b in [('functions=37', 'functions=36'), ('contracts=9', 'contracts=8'),
                     ('rejected-before-entry=1', 'rejected-before-entry=0'),
                     ('main=17 worker=34', 'main=17 worker=17'), ('worker=50', 'worker=33'),
                     ('rip=40114a', 'rip=4010a0'), ('rip=401160', 'rip=4010b6'),
                     ('sent=2304', 'sent=2303'), ('stalled=24', 'stalled=23'),
                     ('observed=26', 'observed=24'), ('calls=147', 'calls=146'),
                     ('inherit=2', 'inherit=1'), ('retired=2', 'retired=1'),
                     ('child=61', 'child=60'), ('badptr=1', 'badptr=0'),
                     ('exit=51', 'exit=50'), ('broken=2', 'broken=1'),
                     ('cr2=4b000000', 'cr2=4b001000'), ('rip=40132b', 'rip=40132c'),
                     ('denied=4', 'denied=3'), ('exit=c0000005', 'exit=51')]:
            with self.subTest(mutation=b):
                self.assertRaises(ValueError, check, [s.replace(a, b) for s in example(1)])
        varied = [s.replace('switched=26 observed=26', 'switched=28 observed=28') for s in example(3)]
        self.assertEqual(check(varied, 3)['pipes']['first']['switches'], 28)

    def test_actual_payloads(self):
        found = lab.inventory(ISO)
        self.assertEqual(len(found), 6)
        runtime.base.exact_payloads(ISO, found, lab.IMAGES)
        for name, (size, digest) in lab.IMAGES.items():
            src = {'NativeRelay.exe': 'native-tls', 'Ferry.exe': 'pipes'}.get(name, 'apiset/fixtures')
            payload = (ROOT / 'compat' / src / name).read_bytes()
            self.assertEqual((len(payload), lab.fs.sha(payload)), (size, digest))


if __name__ == '__main__':
    unittest.main()
