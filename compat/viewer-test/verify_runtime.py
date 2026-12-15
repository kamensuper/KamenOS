#!/usr/bin/env python3
"""Replay ten M6 menu/firmware evidence directories without launching a VM.

python3 verify_runtime.py kamenos-win64-runtime.iso evidence
This checks consistency, not authenticity. Use boot_runtime.py for a fresh VM.
Each serial trace is checked in raw order, not merely by success substrings.
"""
import hashlib
import sys

import boot_runtime as rt
import verify_process as base
from boot_runtime import gui, process, viewer
from check_serial import SUITE, PROTECTIONS

APPS = {**base.APPS, **rt.IMAGES}
NAMES = {**viewer.NAMES, 1: 'runtime-viewer', 3: 'runtime-only'}
TERMINALS = {**base.TERMINALS, 1: {'kwin-tls', 'kwin-thread', 'kwin-gui'},
             3: {'kwin-tls', 'kwin-thread'}}
RUNTIME = 'kwin-probe kwin-protect kwin-dll kwin-life kwin-tls kwin-memory kwin-threads'
TOKENS = {**viewer.TOKENS, 1: RUNTIME + ' kwin-viewer', 3: RUNTIME}
PREFIX = [*SUITE, *PROTECTIONS, *gui.DLL_LINES, *process.LIFE, *rt.TLS, *process.MEM]
CASES = ('first', 'bad-handles', 'guard', 'watchdog', 'repeat')


def thread_rows(rows):
    """Check Relay's observed states, including fault sites in the reviewed PE."""
    gui.require(len(rows) == 11 and rows[-1] == 'KWIN-THREAD: summary pass=5 fail=0',
                'missing thread controls')
    for i, name in enumerate(CASES):
        result, counts = rt.PTRN.fullmatch(rows[2*i]), rt.STATS.fullmatch(rows[2*i+1])
        gui.require(result and counts and result[1] == counts[1] == name, 'wrong case: ' + name)
        rc, code, vec = map(int, result.group(2, 3, 4))
        err, addr, rip = (int(v, 16) for v in result.group(5, 6, 7))
        calls = int(result[8])
        sw, timer, waits, wakes, expired, signals, worker, live, stale, denied = map(int, counts.groups()[1:])
        gui.require(0 < calls <= 512 and timer <= sw < 2048, 'invalid thread accounting')
        if name in ('guard', 'watchdog'):
            # Both cut off a running child; open handles at the snapshot are
            # expected. The result row separately requires reclaimed=1.
            gui.require(code == 0 and sw >= 1 and
                        (wakes, expired, signals, worker, live, stale, denied) == (0, 1, 0, 259, 3, 0, 0),
                        'not a controlled worker stop')
            if name == 'guard':
                gui.require((rc, vec, err, addr, rip) == (1, 14, 6, 0x6efeffff, 0x4010a0),
                            'wrong private worker stack-guard fault')
            else:
                gui.require((rc, vec, err, addr) == (3, 32, 0, 0) and rip in (0x4010b4, 0x4010b6),
                            'watchdog did not interrupt the reviewed PAUSE/JMP loop')
        else:
            gui.require((rc, code, vec, err, addr, rip, live) == (0, 42, 128, 0, 0, 0x600000c9, 0),
                        'unclean relay exit')
            if name == 'bad-handles':
                gui.require((sw, waits, wakes, expired, signals, worker, stale, denied, calls) ==
                            (0, 0, 0, 0, 0, 0, 3, 1, 24), 'wrong invalid-handle results')
            else:
                gui.require(timer >= 10 and waits == wakes + 1 and wakes > 0 and
                            (expired, signals, worker, stale, denied, calls) == (1, 33, 73, 0, 0, 125),
                            'thread did not complete the event handoff')


def raw_suite(raw, tokens, runtime, uefi):
    """Validate the native and diagnostic chain, leaving GUI messages to its owner."""
    lines = [gui.TIMESTAMP.sub('', gui.OVMF.sub('', line.rstrip('\r')))
             for line in raw.decode('utf-8', 'replace').split('\n')]
    expected_fw = 'UEFI' if uefi else 'legacy BIOS'
    gui.require(any(s.startswith('KamenOS ') and ' starting, firmware: ' + expected_fw in s
                    for s in lines), 'wrong firmware')
    gui.require(any(s.startswith('falsfs: mounted') and 'from ram0' in s for s in lines), 'no RAM root')
    m1 = gui.inspect(raw, normal=not tokens, require_desktop=True, protect=bool(tokens))
    gui.require(m1['ok'], 'failed base checks on raw log')
    marks = [line for line in lines if line.startswith(('cmdline:', 'KWIN')) and
             not line.startswith(('KWIN-GUI:', gui.STDOUT))]
    command = 'cmdline: "' + tokens + '"'
    expected = [command]
    if runtime:
        expected.extend(PREFIX)
        gui.require(marks[:len(expected)] == expected, 'wrong TLS, lifecycle, memory or DLL order')
        thread_rows(marks[len(expected):])
    else:
        if tokens:
            expected.extend([*SUITE, *PROTECTIONS])
        gui.require(marks == expected, 'unexpected extra lab in isolated boot')
    desktop = next(i for i, s in enumerate(lines) if s.startswith('desktop: started at '))
    gui.require(lines.index(marks[-1]) < desktop, 'diagnostics did not precede the desktop')
    gui.require(lines.count(gui.SHUTDOWN) == 1 and desktop < lines.index(gui.SHUTDOWN),
                'terminal shutdown missing or out of order')
    return lines, m1


def runtime_checks(raw, entry, uefi):
    _, m1 = raw_suite(raw, TOKENS[entry], entry in (1, 3), uefi)
    checks = rt.checks(raw, entry, uefi)
    prior = dict(checks['m1'])
    prior['serial_sha256'] = hashlib.sha256(raw).hexdigest()
    gui.require(m1 == prior, 'projected base checks disagree with original serial transcript')
    return checks


def check_run(iso, digest, folder, entry, fw):
    report = base.verify_boot(iso, digest, folder, entry, fw,
                              names=NAMES, apps=APPS, check=runtime_checks)
    expected = {'desktop'} | {'terminal-' + name for name in TERMINALS[entry]}
    if entry in (1, 4):
        expected.update(viewer.oracle.STATES)
    if entry == 5:
        expected.update({'open', 'click', 'space'})
    return base.verify_frames(folder, report, expected)


if __name__ == '__main__':
    sys.exit(base.matrix(__doc__, NAMES, check_run))
