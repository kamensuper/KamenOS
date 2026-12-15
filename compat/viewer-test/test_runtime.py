#!/usr/bin/env python3
"""Independent acceptance gate negatives for M6; synthetic inputs only."""
from pathlib import Path
import tempfile
import unittest

import verify_runtime as lab
from verify_runtime import gui, rt, base
from test_viewer import transcript, ROOT

GOOD = 'rc=0 code=42 vec=128 err=0 cr2=0 rip=600000c9 calls=125 reclaimed=1'
HANDOFF = 'switches=44 timer=10 waits=34 wakes=33 expired=1 signals=33 worker=73 handles=0 stale=0 denied=0'
HALT = 'switches=1 timer=0 waits=2 wakes=0 expired=1 signals=0 worker=259 handles=3 stale=0 denied=0'
RELAY = [
    ('first', GOOD, HANDOFF),
    ('bad-handles', GOOD.replace('calls=125', 'calls=24'),
     'switches=0 timer=0 waits=0 wakes=0 expired=0 signals=0 worker=0 handles=0 stale=3 denied=1'),
    ('guard', 'rc=1 code=0 vec=14 err=6 cr2=6efeffff rip=4010a0 calls=19 reclaimed=1', HALT),
    ('watchdog', 'rc=3 code=0 vec=32 err=0 cr2=0 rip=4010b6 calls=19 reclaimed=1', HALT),
    ('repeat', GOOD, HANDOFF)
]


def lines(entry):
    source = transcript(entry)
    if entry in (1, 3):
        prefix = [source[0], 'cmdline: "' + lab.TOKENS[entry] + '"', *lab.PREFIX]
        for name, result, stats in RELAY:
            prefix.extend([f'KWIN-THREAD: {name} pass cpl=3 {result}',
                           f'KWIN-THREAD-STATS: {name} {stats}'])
        source = prefix + ['KWIN-THREAD: summary pass=5 fail=0'] + source[source.index(ROOT):]
    return source


def check(items, entry=1):
    raw = ''.join('[   0.001] ' + i + '\r\n' for i in items).encode('ascii')
    return lab.runtime_checks(raw, entry, False)


class RuntimeAcceptance(unittest.TestCase):
    def test_examples(self):
        for i in lab.NAMES:
            with self.subTest(entry=i):
                data = lines(i)
                result = check(data, i)
                self.assertEqual('threads' in result, i in (1, 3))
                self.assertEqual('static_tls' in result, i in (1, 3))
                self.assertRaises(ValueError, check, data + rt.TLS, i)
                for other in lab.NAMES:
                    if i != other:
                        self.assertRaises(ValueError, check, data, other)

    def test_missing_repeated_or_moved_markers(self):
        good = lines(1)
        for i, marker in enumerate(good):
            if not marker.startswith(('KWIN-THREAD', 'KWIN-TLS')):
                continue
            with self.subTest(marker=marker):
                self.assertRaises(ValueError, check, good[:i] + good[i+1:])
                self.assertRaises(ValueError, check, good[:i] + [marker] + good[i:])
                self.assertRaises(ValueError, check, good[:i-1] + [marker, good[i-1]] + good[i+1:])

    def test_reject_subtle_regressions(self):
        for a, b in [('exe=0 dynamic-live', 'exe=1 dynamic-live'), ('trace=ABDEXabde', 'trace=ABXDEabde'),
                     ('static=2', 'static=1'), ('dynamic-live=0', 'dynamic-live=1'),
                     ('timer=10', 'timer=0'), ('signals=33', 'signals=32'), ('waits=34', 'waits=35'),
                     ('worker=73', 'worker=0'), ('handles=3', 'handles=0'), ('denied=1', 'denied=0'),
                     ('stale=3', 'stale=2'), ('rip=4010a0', 'rip=4010b4'), ('rip=4010b6', 'rip=4010b8'),
                     ('cr2=6efeffff', 'cr2=6efefffe'), ('calls=125', 'calls=124'),
                     ('reclaimed=1', 'reclaimed=0'), ('pass=5 fail=0', 'pass=4 fail=1')]:
            with self.subTest(mutation=b):
                self.assertRaises(ValueError, check, [s.replace(a, b) for s in lines(1)])
        self.assertTrue(check([s.replace('rip=4010b6', 'rip=4010b4') for s in lines(1)])['shutdown'])

    def test_images(self):
        root = Path(__file__).resolve().parents[1]
        images = {name: (root / ('threads' if name == 'Relay.exe' else 'tls/fixtures') /
                         name).read_bytes() for name in rt.IMAGES}
        data = b''.join(images.values())
        with tempfile.TemporaryDirectory() as work:
            scratch = Path(work) / 'payloads.bin'
            scratch.write_bytes(data)
            found = rt.runtime_inventory(scratch)
            base.exact_payloads(scratch, found, rt.IMAGES)
            scratch.write_bytes(data.replace(images['reject/store.dll'], images['store.dll']))
            self.assertRaises(ValueError, base.exact_payloads, scratch, found, rt.IMAGES)
            self.assertRaises(ValueError, rt.runtime_inventory, scratch)


if __name__ == '__main__':
    unittest.main()
