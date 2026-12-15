#!/usr/bin/env python3
"""Check only the verified original images' critical-section imports, not PE execution."""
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
    parser.add_argument('--single-only', action='store_true',
                        help='Do not require the separate private Relay park/wake extension')
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='kwin-ff-cs-') as name:
        work = Path(name)
        api = ('InitializeCriticalSection', 'InitializeCriticalSectionAndSpinCount',
               'InitializeCriticalSectionEx', 'EnterCriticalSection', 'TryEnterCriticalSection',
               'LeaveCriticalSection', 'DeleteCriticalSection')
        hosts = {'kernel32.dll': {api[i]: 0x3d9 + i for i in [2, 3, 5, 6]},
                 'api-ms-win-core-synch-l1-1-0.dll': {k: 0x3d9 + i for i, k in enumerate(api[:6])}}
        with (work / 'cs_rows.inc').open('w', encoding='ascii') as out:
            for i, image in enumerate(PIN):
                for dll, symbol in normal(args.inputs.resolve() / image):
                    allow = hosts.get(dll, {}).get(symbol, 0)
                    print('{%s,%s,%d,%d},' % (json.dumps(dll), json.dumps(symbol), allow, i), file=out)
        for enabled in ([False] if args.single_only else [False, True]):
            flags = [args.cc, '-std=c11', '-I.', '-Ikernel', '-I' + name,
                     '-Wall', '-Wextra', '-Wpedantic', '-Werror', '-fno-common']
            if enabled:
                flags += ['-DKWIN_FF_WAIT_SCHEDULER']
            cs = 'compat/firefox/kwin_ff_cs.c'
            relay = 'compat/threads/kwin_threads.c'
            for src in (cs, relay):
                subprocess.run(flags + ['-O2', '-Wconversion', '-Wshadow', '-ffreestanding',
                                         '-mno-red-zone', '-mno-sse', '-mno-sse2', '-mcmodel=kernel',
                                         '-fno-pie', '-fno-stack-protector', '-c', src,
                                         '-o', str(work / 'check.o')], cwd=BASE, check=True)
            sources = ['compat/firefox/tests/cs.c', cs, relay,
                       'kernel/kwin_pe.c', 'kernel/kwin_vm.c', 'kernel/kwin_invoke.c',
                       'kernel/kwin_process.c', 'kernel/kwin_static_tls.c',
                       'kernel/kwin_time.c', 'kernel/kwin_memory.c']
            if enabled:
                sources += ['compat/firefox/kwin_ff_wait.c', 'compat/firefox/kwin_ff_handles.c']
            flags += ['-O1', '-g', '-DKWIN_VM_HOST_TEST', '-fno-omit-frame-pointer',
                      '-fno-pie', '-no-pie']
            if not args.no_sanitize:
                flags += ['-fsanitize=address,undefined', '-fno-sanitize-recover=all']
            subprocess.run(flags + sources + ['-o', str(work / 'cs')], cwd=BASE, check=True)
            env = dict(os.environ, ASAN_OPTIONS='detect_leaks=0:halt_on_error=1',
                       UBSAN_OPTIONS='halt_on_error=1')
            subprocess.run([str(work / 'cs')], cwd=work, env=env, check=True)


if __name__ == '__main__':
    main()

