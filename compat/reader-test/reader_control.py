#!/usr/bin/env python3
"""Prove Reader pixels follow one changed byte of a real FalsFS document.

Usage: python3 reader_control.py release.iso fresh-control-dir --baseline evidence/6-bios
Use --uefi and evidence/6-uefi to repeat there. The input ISO is opened only
for reading. A sparse one-byte variant is booted from a temporary directory
and discarded. Separate evidence is labeled as a control, never a release run.
"""
from pathlib import Path
import copy
import hashlib
import json
import sys
import tempfile
from PIL import Image

import boot_reader as app
from boot_reader import gui, viewer, pixels, fs
from verify_reader import check_run


def sparse_copy(src, dst, at):
    """Stream all bytes to a brand-new temporary ISO except one printable letter."""
    before, after = hashlib.sha256(), hashlib.sha256()
    pos = changed = 0
    with src.open('rb') as original, dst.open('xb') as variant:
        while True:
            part = original.read(65536)
            if not part:
                break
            before.update(part)
            if pos <= at < pos + len(part):
                i = at - pos
                gui.require(part[i] == ord('T'), 'unexpected source document byte')
                part = part[:i] + b'W' + part[i+1:]
                changed += 1
            after.update(part)
            if part.count(0) == len(part):
                variant.seek(len(part), 1)
            else:
                variant.write(part)
            pos += len(part)
        variant.truncate(pos)
    gui.require(changed == 1 and before.digest() != after.digest(), 'control did not change one letter')
    return before.hexdigest(), after.hexdigest()


def count_deltas(original_dir, variant_dir):
    """Verify that all changed body pixels occupy just one 24px text line."""
    result = {}
    for state in pixels.STATES:
        with Image.open(original_dir / (state + '.png')) as a, Image.open(variant_dir / (state + '.png')) as b:
            old = a.convert('RGB').crop(pixels.BODY).tobytes()
            new = b.convert('RGB').crop(pixels.BODY).tobytes()
        width = pixels.BODY[2]-pixels.BODY[0]
        changed = [i//3 for i in range(0, len(old), 3) if old[i:i+3] != new[i:i+3]]
        if state in ('notes', 'home', 'reload'):
            gui.require(changed and all((v//width)//24 == 4 for v in changed),
                        'document edit did not stay on the expected text line')
        else:
            gui.require(not changed, 'unrelated page changed: ' + state)
        result[state] = len(changed)
    gui.require(result['notes'] == result['home'] == result['reload'], 'inconsistent reopen')
    return result


def compare(original, directory, baseline, uefi, variant, report):
    fw = 'uefi' if uefi else 'bios'
    source = gui.digest(original)
    check_run(original, source, baseline, 6, fw)
    ref = json.loads((baseline / 'boot.json').read_text())
    gui.require(report['images'] == ref['images'], 'release executable changed')
    check_run(variant, gui.digest(variant), directory, 6, fw, control=True)
    return count_deltas(baseline, directory)


def main():
    cli = viewer.parser_for(__doc__)
    cli.add_argument('--baseline', required=True, type=Path, help='passing Reader-only (#6) evidence')
    cli.add_argument('--replay', action='store_true', help='recheck existing control evidence without QEMU')
    opts = cli.parse_args()
    opts.entry = 6
    ui = 'uefi' if opts.uefi else 'bios'
    original = opts.iso.resolve(strict=True)
    baseline = opts.baseline.resolve(strict=True)
    evidence = opts.out.resolve()
    if not opts.replay:
        if evidence.exists():
            cli.error('choose a fresh control output directory')
        evidence.mkdir(mode=0o700, parents=True)
    docs, records, _, _ = app.inspect_reader(original)
    source = gui.digest(original)
    check_run(original, source, baseline, 6, ui)
    at = records['/usr/share/kwin/notes.txt']['offset_in_iso'] + docs['notes.txt'].index(b'Then the ridge')
    with tempfile.TemporaryDirectory(prefix='kwin-control-') as temp:
        variant = Path(temp) / 'reader-control.iso'
        old_hash, new_hash = sparse_copy(original, variant, at)
        gui.require(old_hash == source and gui.digest(variant) == new_hash, 'variant integrity failure')
        manifest = evidence / 'boot.json'
        if opts.replay:
            report = json.loads(manifest.read_text())
        else:
            trial = copy.copy(opts)
            trial.iso, trial.out = variant, evidence
            report = dict(passed=False, schema=1)
            try:
                app.run(trial, report, control=True)
            except Exception as exc:
                report.update(passed=False, error=str(exc))
                raise
            finally:
                manifest.write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
        deltas = compare(original, evidence, baseline, opts.uefi, variant, report)
        gui.require(gui.digest(original) == source, 'original ISO changed during test')
        summary = dict(source_iso_sha256=source, control_iso_sha256=new_hash, firmware=ui,
                       path='/usr/share/kwin/notes.txt', absolute_iso_offset=at, before='T', after='W',
                       unchanged_executables=len(report['images']), changed_body_pixels=deltas,
                       source_fnv=fs.fnv(docs['notes.txt']),
                       control_fnv=report['documents']['/usr/share/kwin/notes.txt']['fnv'])
        summary_path = evidence / 'control.json'
        if opts.replay:
            gui.require(json.loads(summary_path.read_text()) == summary, 'changed comparison')
        else:
            summary_path.write_text(json.dumps(summary, indent=2, sort_keys=True) + '\n')
        print(json.dumps(summary, indent=2))


if __name__ == '__main__':
    sys.exit(main())
