#!/usr/bin/env python3
"""Check only the verified original images' private process and job imports, not PE execution."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile
from check_providers import BASE, PIN, normal


# All five verified release images have ordinary named import tables.
PIN.update({
    'msvcp140.dll': ('7c26614e1d733892c2deac7e245ce115504b1d80592dd0a01b08e3e5a55f89ca', 185, 14),
    'vcruntime140.dll': ('d1f4225df2cd877dbf130d5668a021dce3f94118455ff5ec952061c30afc9ce7', 35, 6),
    'vcruntime140_1.dll': ('a7146c08f89fe5b04541ab507cdb59ff7b44534d4ba3c668a426c6450a03434e', 27, 5),
})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('inputs', type=Path)
    parser.add_argument('--cc', default=os.environ.get('CC', 'cc'))
    parser.add_argument('--no-sanitize', action='store_true')
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='kwin-ff-child-') as name:
        work = Path(name)
        allow = {'CreateProcessW': 0x352}
        with (work / 'child_rows.inc').open('w', encoding='ascii') as out:
            for i, image in enumerate(PIN):
                rows = normal(args.inputs.resolve() / image)
                for dll, symbol in rows:
                    op = allow.get(symbol, 0) if dll == 'kernel32.dll' else 0
                    print('{%s,%s,%d,%d},' % (json.dumps(dll), json.dumps(symbol), op, i), file=out)
        flags = [args.cc, '-std=c11', '-I.', '-Ikernel', '-I' + name,
                 '-Wall', '-Wextra', '-Wpedantic', '-Werror', '-fno-common']
        flags.append('-DKWIN_FF_CHILD_SCHEDULER')
        job = 'compat/firefox/kwin_ff_child.c'
        lock = 'compat/firefox/kwin_ff_childlock.c'
        subprocess.run(flags + ['-O2', '-Wconversion', '-Wshadow', '-ffreestanding',
                                 '-mno-red-zone', '-mno-sse', '-mno-sse2', '-mcmodel=kernel',
                                 '-fno-pie', '-fno-stack-protector', '-c', job,
                                 '-o', str(work / 'check.o')], cwd=BASE, check=True)
        subprocess.run([f for f in flags if f != '-DKWIN_FF_CHILD_SCHEDULER'] +
                       ['-O2', '-Wconversion', '-Wshadow', '-ffreestanding', '-mno-red-zone',
                        '-mno-sse', '-mno-sse2', '-mcmodel=kernel', '-fno-pie',
                        '-fno-stack-protector', '-c', lock, '-o', str(work / 'policy.o')],
                       cwd=BASE, check=True)
        sources = ['compat/firefox/tests/child.c', job, lock, 'compat/firefox/kwin_ff_job.c', 'compat/firefox/kwin_crtinit.c',
                   'compat/firefox/kwin_ff_handles.c', 'kernel/kwin_vm.c',
                   'kernel/kwin_invoke.c', 'kernel/kwin_process.c']
        flags += ['-O1', '-g', '-DKWIN_VM_HOST_TEST', '-fno-omit-frame-pointer',
                  '-fno-pie', '-no-pie']
        if not args.no_sanitize:
            flags += ['-fsanitize=address,undefined', '-fno-sanitize-recover=all']
        subprocess.run(flags + sources + ['-o', str(work / 'job')], cwd=BASE, check=True)
        env = dict(os.environ, ASAN_OPTIONS='detect_leaks=0:halt_on_error=1',
                   UBSAN_OPTIONS='halt_on_error=1')
        subprocess.run([str(work / 'job')], cwd=work, env=env, check=True)


if __name__ == '__main__':
    main()

