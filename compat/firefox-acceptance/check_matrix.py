#!/usr/bin/env python3
"""Replay all four full-closure firmware/entropy cases against one private ISO."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
import identity
import prepare
from prepare import require
import test_controls


def matrix(iso, evidence, release, inputs):
    prepare.verify_signed(release)
    source = identity.inside(iso, inputs, True)
    image_hash = prepare.digest(iso)
    module = list(source['images'].values())
    totals = {key:sum(im['normal_links'][key] for im in module)
              for key in ('code','data','providers','missing')}
    totals['ordinary'] = sum(im['normal'] for im in module)
    totals['delayed'] = sum(im['delay'] for im in module)
    require(totals['ordinary'] == sum(totals[k] for k in ('code','data','providers','missing')),
            'incorrect total')
    cases = []
    observed_serial = set()
    for firmware in ('bios','uefi'):
        for seeded in (False,True):
            leaf = f'closure-{firmware}-' + ('on' if seeded else 'off')
            folder = evidence/leaf
            checks = test_controls.tests(iso, folder, source, inputs, firmware, seeded)
            require(checks['iso_sha256'] == image_hash, 'different ISO in '+leaf)
            boot = json.loads((folder/'boot.json').read_text())
            require(boot['serial_sha256'] not in observed_serial,'repeated serial log')
            observed_serial.add(boot['serial_sha256'])
            if firmware=='uefi':
                require(boot['ovmf_code_sha256'] != boot['ovmf_vars_sha256'], 'bad pflash record')
            else:
                require('ovmf_code_sha256' not in boot and 'ovmf_vars_sha256' not in boot,
                        'unexpected pflash in legacy boot record')
            if (folder/'controls.json').exists():
                require(json.loads((folder/'controls.json').read_text()) == checks, 'changed test result')
            cases.append(dict(directory=leaf, cpu=boot['cpu'], firmware=firmware,
                              stop=checks['stage'], rejected_mutations=checks['rejected'],
                              serial_sha256=boot['serial_sha256'], terminal_shutdown=True,
                              cpu_trace_sha256=prepare.digest(folder/'entry.log')))
    return dict(schema=1, release=source['release'], iso_sha256=image_hash,
                kernel_sha256=source['kernel_sha256'], verified_readonly_images=len(module),
                import_references=totals, cases=cases, result='verified pre-entry stops only',
                firefox_running=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('iso',type=Path)
    parser.add_argument('evidence',type=Path)
    parser.add_argument('--release',type=Path,required=True)
    parser.add_argument('--inputs',type=Path,required=True)
    opts = parser.parse_args()
    print(json.dumps(matrix(opts.iso,opts.evidence,opts.release,opts.inputs),indent=2,sort_keys=True))


if __name__ == '__main__':
    try:
        main()
    except (OSError, KeyError, TypeError, ValueError, RuntimeError, subprocess.SubprocessError) as err:
        sys.exit('Firefox matrix rejected: '+str(err))
