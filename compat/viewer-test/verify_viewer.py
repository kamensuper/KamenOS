#!/usr/bin/env python3
"""Offline consistency check for the ten Viewer lab menu/firmware runs.

Usage: python3 verify_viewer.py kamenos-win64-viewer.iso evidence
Expected subdirectories: 1-bios, 1-uefi, ..., 5-bios, 5-uefi. Does not
authenticate the origin of a capture. To reproduce, boot with boot_viewer.py.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

from PIL import Image

import boot_viewer as lab
from boot_viewer import gui, oracle

TERMINAL = {1: {'kwin-dll', 'kwin-gui'}, 2: {'desktop'}, 3: {'kwin-dll'},
            4: {'kwin-gui'}, 5: {'kwin-gui'}}


def payloads(iso, images):
    expected = {**gui.DLL_FILES, **lab.APPS}
    gui.require(set(images) == set(expected), 'wrong embedded PE inventory')
    with iso.open('rb') as disc:
        for name, (size, digest) in expected.items():
            item = images[name]
            gui.require(item['bytes'] == size and item['sha256'] == digest,
                        'incorrect fixture manifest: ' + name)
            pos = item['offset_in_iso']
            gui.require(0 <= pos <= iso.stat().st_size - size, 'invalid embedded position')
            disc.seek(pos)
            gui.require(hashlib.sha256(disc.read(size)).hexdigest() == digest,
                        'wrong bytes in ISO at claimed offset: ' + name)


def frames(folder, report, entry, cycles):
    expected = {'desktop'} | {'terminal-' + name for name in TERMINAL[entry]}
    if entry in (1, 4):
        expected.update(oracle.STATES)
    if entry == 5:
        expected.add('open')
        for i in range(cycles):
            suffix = '-' + str(i + 1) if i else ''
            expected.update({'click' + suffix, 'space' + suffix})
    screenshots = report['screenshots']
    gui.require(set(screenshots) == expected, 'wrong capture set')
    total = 0
    for name in sorted(expected):
        path = folder / (name + '.png')
        claimed = screenshots[name]
        gui.require(gui.digest(path) == claimed['sha256'], 'modified capture: ' + name)
        with Image.open(path) as raw:
            gui.require(raw.format == 'PNG' and raw.size == oracle.FRAME, 'unexpected screen: ' + name)
            im = raw.convert('RGB')
        if name in oracle.STATES:
            measured = oracle.verify(im, name)
            total += measured['pixels']
        elif name == 'desktop':
            measured = lab.desktop_pixels(im)
        elif name.startswith('terminal-'):
            gui.require(claimed['sha256'] != screenshots['desktop']['sha256'], 'no terminal change')
            continue
        else:
            measured = gui.pixels(im, 'received' if name.startswith('click') else 'ready')
        gui.require(claimed['visible'] == measured, 'pixel counters disagree: ' + name)
    return total


def check_run(iso, sha, folder, entry, firmware):
    report = json.loads((folder / 'boot.json').read_text())
    gui.require(report['passed'] is True and report['qemu_exit'] == 0 and
                report['guest_disks'] == 0 and report['network'] is False,
                'not a passing offline boot')
    gui.require(report['menu_entry'] == entry and report['mode'] == lab.NAMES[entry] and
                report['firmware'] == firmware and report['iso_sha256'] == sha,
                'different firmware, menu choice or ISO')
    if firmware == 'uefi':
        for name in ('ovmf_code_sha256', 'ovmf_vars_sha256'):
            gui.require(re.fullmatch(r'[0-9a-f]{64}', report[name]), 'missing firmware hash')
    payloads(iso, report['images'])
    cycles = report['signal_cycles'] if entry == 5 else 1
    gui.require(1 <= cycles <= 20, 'unsupported cycle count')
    raw = (folder / 'serial.log').read_bytes()
    gui.require(hashlib.sha256(raw).hexdigest() == report['serial_sha256'], 'modified serial log')
    gui.require(report['checks'] == lab.serial_checks(raw, entry, firmware == 'uefi', cycles),
                'recorded checks do not match serial replay')
    return frames(folder, report, entry, cycles)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('iso', type=Path)
    parser.add_argument('evidence', type=Path)
    opts = parser.parse_args()
    digest = gui.digest(opts.iso)
    total = 0
    for entry, name in lab.NAMES.items():
        for fw in ('bios', 'uefi'):
            subdir = f'{entry}-{fw}'
            try:
                n = check_run(opts.iso, digest, opts.evidence / subdir, entry, fw)
            except (OSError, ValueError, KeyError, TypeError) as exc:
                print(subdir + ': ' + str(exc), file=sys.stderr)
                return 1
            total += n
            print(f'{subdir} {name}: OK' + (f' ({n:,} image pixels)' if n else ''))
    print(f'10/10 evidence sets consistent; {total:,} image pixels checked. ISO: {digest}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
