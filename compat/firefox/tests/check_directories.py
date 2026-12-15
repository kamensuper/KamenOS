#!/usr/bin/env python3
"""Check only the verified launcher's three private directory services."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile
from check_providers import BASE, PIN, normal


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('inputs', type=Path)
    parser.add_argument('--cc', default=os.environ.get('CC', 'cc'))
    parser.add_argument('--no-sanitize', action='store_true')
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='kwin-ff-directory-') as name:
        work = Path(name)
        expected = {'GetWindowsDirectoryW', 'GetSystemDirectoryW', 'GetTempPathW'}
        with (work / 'directory_rows.inc').open('w', encoding='ascii') as out:
            for i, image in enumerate(PIN):
                for dll, symbol in normal(args.inputs.resolve() / image):
                    allow = dll == 'kernel32.dll' and symbol in expected
                    print('{%s,%s,%d,%d},' % (json.dumps(dll), json.dumps(symbol), allow, i), file=out)
        flags = [args.cc, '-std=c11', '-I.', '-Ikernel', '-I' + name,
                 '-Wall', '-Wextra', '-Wpedantic', '-Werror', '-fno-common']
        src = 'compat/firefox/kwin_ff_directories.c'
        subprocess.run(flags + ['-O2', '-Wconversion', '-Wshadow', '-ffreestanding',
                                 '-mno-red-zone', '-mno-sse', '-mno-sse2', '-mcmodel=kernel',
                                 '-fno-pie', '-fno-stack-protector', '-c', src,
                                 '-o', str(work / 'directories.o')], cwd=BASE, check=True)
        sources = ['compat/firefox/tests/directories.c', src, 'compat/profile/kwin_profile.c',
                   'compat/dll/kwin_link.c', 'compat/dll/kwin_dll.c', 'kernel/kwin_pe.c',
                   'kernel/kwin_vm.c', 'kernel/kwin_invoke.c', 'kernel/kwin_process.c']
        flags += ['-O1', '-g', '-DKWIN_VM_HOST_TEST', '-fno-omit-frame-pointer',
                  '-fno-pie', '-no-pie']
        if not args.no_sanitize:
            flags += ['-fsanitize=address,undefined', '-fno-sanitize-recover=all']
        subprocess.run(flags + sources + ['-o', str(work / 'directories')], cwd=BASE, check=True)
        env = dict(os.environ, ASAN_OPTIONS='detect_leaks=0:halt_on_error=1',
                   UBSAN_OPTIONS='halt_on_error=1')
        subprocess.run([str(work / 'directories')], cwd=work, env=env, check=True)


if __name__ == '__main__':
    main()
