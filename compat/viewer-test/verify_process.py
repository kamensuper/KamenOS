#!/usr/bin/env python3
"""Replay ten M5 menu/firmware evidence directories without launching a VM.

python3 verify_process.py kamenos-win64-process.iso evidence
This checks consistency, not authenticity. Use boot_process.py for a fresh VM.
All PE digests, serial order and rendered states are rechecked against the ISO,
raw logs and PNG bytes; no graphics API or Windows installation is required.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys
from PIL import Image

import boot_process as service
from boot_process import gui, viewer
from check_serial import SUITE, PROTECTIONS

APPS = {**gui.DLL_FILES, **viewer.APPS, **service.IMAGES}
NAMES = {**viewer.NAMES, 1: 'process-viewer', 3: 'process-only'}
TERMINALS = {1: {'kwin-life', 'kwin-mem', 'kwin-gui'}, 2: {'desktop'},
             3: {'kwin-life', 'kwin-mem'}, 4: {'kwin-gui'}, 5: {'kwin-gui'}}
TOKENS = {**viewer.TOKENS,
          1: 'kwin-probe kwin-protect kwin-dll kwin-life kwin-memory kwin-viewer',
          3: 'kwin-probe kwin-protect kwin-dll kwin-life kwin-memory'}


def exact_payloads(iso, claimed, expected):
    gui.require(set(claimed) == set(expected), 'wrong embedded PE inventory')
    with iso.open('rb') as disc:
        for name, (size, digest) in expected.items():
            item = claimed[name]
            gui.require(item['bytes'] == size and item['sha256'] == digest,
                        'incorrect fixture manifest: ' + name)
            pos = item['offset_in_iso']
            gui.require(0 <= pos <= iso.stat().st_size - size, 'invalid embedded position')
            disc.seek(pos)
            gui.require(hashlib.sha256(disc.read(size)).hexdigest() == digest,
                        'wrong bytes in ISO at claimed offset: ' + name)


def process_checks(raw, entry, uefi):
    """Check all *original* bytes and marker ordering before narrower M4 projection."""
    decoded = [gui.TIMESTAMP.sub('', gui.OVMF.sub('', line.rstrip('\r')))
               for line in raw.decode('utf-8', 'replace').split('\n')]
    expected = [*SUITE, *PROTECTIONS] if entry != 2 else []
    if entry in (1, 3):
        expected.extend([*gui.DLL_LINES, *service.LIFE, *service.MEM])
    cmd = 'cmdline: "' + TOKENS[entry] + '"'
    marks = [line for line in decoded if line.startswith(('cmdline:', 'KWIN')) and
             not line.startswith(('KWIN-GUI:', gui.STDOUT))]
    gui.require(marks == [cmd] + expected, 'wrong menu tokens or diagnostic order')
    desktop = [i for i, line in enumerate(decoded) if line.startswith('desktop: started at ')]
    gui.require(len(desktop) == 1 and decoded.index(marks[-1]) < desktop[0],
                'desktop recovery missing or precedes diagnostics')
    m1 = gui.inspect(raw, normal=entry == 2, require_desktop=True, protect=entry != 2)
    gui.require(m1['ok'], 'failed base checks on raw log')
    checks = service.checks(raw, entry, uefi)
    # The embedded prior verifier may digest a projection of this raw log.
    # All other base results must be identical.
    prior = dict(checks['m1'])
    prior['serial_sha256'] = hashlib.sha256(raw).hexdigest()
    gui.require(m1 == prior, 'base check projection disagrees with raw transcript')
    return checks


def visible_state(image, name):
    if name in viewer.oracle.STATES:
        return viewer.oracle.verify(image, name)
    if name == 'desktop':
        return viewer.desktop_pixels(image)
    if name in ('open', 'click', 'space'):
        return gui.pixels(image, 'received' if name == 'click' else 'ready')
    raise ValueError('unsupported screen: ' + name)


def verify_frames(folder, report, expected, measure=visible_state):
    screenshots = report['screenshots']
    gui.require(set(screenshots) == expected, 'wrong screen capture set')
    total = 0
    for name in sorted(expected):
        path = folder / (name + '.png')
        claimed = screenshots[name]
        gui.require(gui.digest(path) == claimed['sha256'], 'modified capture: ' + name)
        with Image.open(path) as raw:
            gui.require(raw.format == 'PNG' and raw.size == viewer.oracle.FRAME,
                        'unexpected screen: ' + name)
            im = raw.convert('RGB')
        if name.startswith('terminal-'):
            gui.require(claimed['sha256'] != screenshots['desktop']['sha256'], 'no terminal change')
            continue
        measured = measure(im, name)
        total += measured.get('pixels', 0)
        gui.require(claimed['visible'] == measured, 'pixel counters disagree: ' + name)
    return total


def verify_boot(iso, iso_sha, folder, entry, firmware, *, names=NAMES, apps=APPS, check=process_checks):
    report = json.loads((folder / 'boot.json').read_text())
    gui.require(report['passed'] is True and report['qemu_exit'] == 0 and
                report['guest_disks'] == 0 and report['network'] is False,
                'not a passing offline boot')
    gui.require(report['menu_entry'] == entry and report['mode'] == names[entry] and
                report['firmware'] == firmware and report['iso_sha256'] == iso_sha,
                'different firmware, menu choice or ISO')
    if firmware == 'uefi':
        for name in ('ovmf_code_sha256', 'ovmf_vars_sha256'):
            gui.require(re.fullmatch(r'[0-9a-f]{64}', report[name]), 'missing firmware hash')
    exact_payloads(iso, report['images'], apps)
    raw = (folder / 'serial.log').read_bytes()
    gui.require(hashlib.sha256(raw).hexdigest() == report['serial_sha256'], 'modified serial log')
    gui.require(report['checks'] == check(raw, entry, firmware == 'uefi'),
                'recorded checks do not match serial replay')
    return report


def check_run(iso, sha, folder, entry, firmware):
    report = verify_boot(iso, sha, folder, entry, firmware)
    expected = {'desktop'} | {'terminal-' + name for name in TERMINALS[entry]}
    if entry in (1, 4):
        expected.update(viewer.oracle.STATES)
    if entry == 5:
        expected.update({'open', 'click', 'space'})
    return verify_frames(folder, report, expected)


def matrix(description, names, run):
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument('iso', type=Path)
    parser.add_argument('evidence', type=Path)
    opts = parser.parse_args()
    digest = gui.digest(opts.iso)
    total = 0
    for entry, name in names.items():
        for fw in ('bios', 'uefi'):
            subdir = f'{entry}-{fw}'
            try:
                n = run(opts.iso, digest, opts.evidence / subdir, entry, fw)
            except (OSError, ValueError, KeyError, TypeError) as exc:
                print(subdir + ': ' + str(exc), file=sys.stderr)
                return 1
            total += n
            print(f'{subdir} {name}: OK' + (f' ({n:,} image pixels)' if n else ''))
    size = 2 * len(names)
    print(f'{size}/{size} evidence sets consistent; {total:,} image pixels checked. ISO: {digest}')
    return 0


if __name__ == '__main__':
    sys.exit(matrix(__doc__, NAMES, check_run))
