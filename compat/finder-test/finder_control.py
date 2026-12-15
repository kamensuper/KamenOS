#!/usr/bin/env python3
"""Causal control: one changed byte in FalsFS must reverse two real queries.

python3 finder_control.py release.iso fresh-output --baseline evidence/7-bios
Repeat with --uefi and evidence/7-uefi. Add --replay to validate a previously
captured control without QEMU. The original is read-only. Only a sparse private
temporary variant receives the change and it is discarded after the run.
"""
from pathlib import Path
import copy
import hashlib
import json
import sys
import tempfile
from PIL import Image

import boot_finder as lab
from boot_finder import gui, viewer, pixels, fs
from verify_finder import check_run

DOC = '/usr/share/kwin/notes.txt'


def sparse_copy(src, dst, at):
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
                gui.require(part[i] == ord('y'), 'unexpected source document byte')
                part = part[:i] + b'z' + part[i+1:]
                changed += 1
            after.update(part)
            if part.count(0) == len(part):
                variant.seek(len(part), 1)
            else:
                variant.write(part)
            pos += len(part)
        variant.truncate(pos)
    gui.require(changed == 1 and before.digest() != after.digest(), 'one-letter substitution failed')
    return before.hexdigest(), after.hexdigest()


def differences(baseline, control, name):
    """Count actual client RGB pixels only, excluding unrelated desktop and clock."""
    box = (140, 149, 884, 645)
    with Image.open(baseline / (name+'.png')) as a, Image.open(control / (name+'.png')) as b:
        old = a.convert('RGB').crop(box).tobytes()
        new = b.convert('RGB').crop(box).tobytes()
    if old == new:
        return []
    return [(box[0]+(i//3)%744, box[1]+(i//3)//744) for i in range(0, len(old), 3)
            if old[i:i+3] != new[i:i+3]]


def compare(original, directory, baseline, uefi, variant, report, data):
    fw = 'uefi' if uefi else 'bios'
    check_run(original, gui.digest(original), baseline, 7, fw)
    ref = json.loads((baseline / 'boot.json').read_text())
    gui.require(report['images'] == ref['images'], 'release executable changed')
    check_run(variant, gui.digest(variant), directory, 7, fw, control=True)
    before, after = ref['screenshots'], report['screenshots']
    counts = {name:[r[name]['visible']['hits'] for r in (before,after)] for name in ('sky','skz')}
    gui.require(counts == {'sky':[1, 0], 'skz':[0, 1]}, 'control did not reverse the two searches')
    # Both files share the same two-letter search. On the final result only
    # the last character of the word changed, not its highlight or its status.
    offset = data.index(b'sky.') + 2
    row, col = data[:offset].count(b'\n'), len(data[:offset].rsplit(b'\n',1)[-1])
    x, y = 192+col*8, 195+row*21
    deltas = {}
    for name in sorted(pixels.STATES):
        changed = differences(baseline, directory, name)
        if name == 'last':
            gui.require(changed and all(x <= a < x+8 and y <= b < y+17 for a,b in changed),
                        'unexpected change outside the single edited glyph')
        elif name in counts:
            gui.require(len(changed) > 1000, 'query did not change visible document')
        else:
            gui.require(not changed, 'unrelated Finder state changed: '+name)
        deltas[name] = len(changed)
    return counts, deltas


def main():
    cli = viewer.parser_for(__doc__)
    cli.add_argument('--baseline', required=True, type=Path, help='passing Finder-only (#7) evidence')
    cli.add_argument('--replay', action='store_true', help='recheck existing evidence without QEMU')
    opts = cli.parse_args()
    opts.entry = 7
    fw = 'uefi' if opts.uefi else 'bios'
    original = opts.iso.resolve(strict=True)
    baseline = opts.baseline.resolve(strict=True)
    out = opts.out.resolve()
    if not opts.replay:
        if out.exists():
            cli.error('choose a fresh control output directory')
        out.mkdir(mode=0o700,parents=True)
    source = gui.digest(original)
    check_run(original, source, baseline, 7, fw)
    docs, records, *_ = lab.assets(original)
    data = docs['notes.txt']
    gui.require(data.count(b'sky.') == 1, 'source search term missing or ambiguous')
    at = records[DOC]['offset_in_iso'] + data.index(b'sky.') + 2
    with tempfile.TemporaryDirectory(prefix='kwin-find-control-') as td:
        variant = Path(td) / 'finder-control.iso'
        old_hash, new_hash = sparse_copy(original, variant, at)
        gui.require(old_hash == source and gui.digest(variant) == new_hash, 'variant integrity failure')
        manifest = out / 'boot.json'
        if opts.replay:
            report = json.loads(manifest.read_text())
        else:
            trial = copy.copy(opts)
            trial.iso, trial.out = variant, out
            report = dict(passed=False, schema=1)
            try:
                lab.run(trial, report, control=True)
            except Exception as exc:
                report.update(passed=False, error=str(exc))
                raise
            finally:
                manifest.write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
        counts, changes = compare(original, out, baseline, opts.uefi, variant, report, data)
        gui.require(gui.digest(original) == source, 'original ISO changed during test')
        summary = dict(source_iso_sha256=source, control_iso_sha256=new_hash, firmware=fw,
                       path=DOC, absolute_iso_offset=at, before='y', after='z',
                       unchanged_executables=len(report['images']), changed_client_pixels=changes,
                       search_hits_before_and_after=counts, source_fnv=fs.fnv(data),
                       control_fnv=report['documents'][DOC]['fnv'])
        summary_path = out / 'control.json'
        if opts.replay:
            gui.require(json.loads(summary_path.read_text()) == summary, 'changed comparison')
        else:
            summary_path.write_text(json.dumps(summary, indent=2, sort_keys=True) + '\n')
        print(json.dumps(summary, indent=2))


if __name__ == '__main__':
    sys.exit(main())
