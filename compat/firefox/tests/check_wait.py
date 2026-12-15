#!/usr/bin/env python3
"""Check exact Win64 synchronization imports and both real dispatch paths."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile
from check_providers import BASE, PIN, normal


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
    with tempfile.TemporaryDirectory(prefix='kwin-ff-wait-') as name:
        work = Path(name)
        ops = 'CreateWaitableTimerExA SetWaitableTimerEx CreateMutexW ReleaseMutex CreateSemaphoreExW CreateEventExW WaitForSingleObjectEx Sleep'.split()
        kernel = {op:0x2b9+i for i,op in enumerate(ops) if i!=1}
        kernel['WaitForSingleObject']=0x345
        kernel.update({'GetExitCodeThread':0x346, 'SwitchToThread':0x2ec})
        kernel.update({'CreateIoCompletionPort':0x2d0, 'PostQueuedCompletionStatus':0x2d1,
                       'GetQueuedCompletionStatus':0x2d2})
        hosts = {'kernel32.dll':kernel,
                 'api-ms-win-core-synch-l1-1-0.dll':{'WaitForSingleObject':0x345,'SetWaitableTimerEx':0x2ba},
                 'api-ms-win-core-synch-l1-2-0.dll':{'Sleep':0x2c0}}
        with (work / 'wait_rows.inc').open('w', encoding='ascii') as out:
            for i, image in enumerate(PIN):
                for dll, symbol in normal(args.inputs.resolve() / image):
                    allow = hosts.get(dll,{}).get(symbol,0)
                    print('{%s,%s,%d,%d},' % (json.dumps(dll), json.dumps(symbol), allow, i), file=out)
        for enabled in (False, True):
            flags = [args.cc, '-std=c11', '-I.', '-Ikernel', '-I' + name,
                     '-Wall', '-Wextra', '-Wpedantic', '-Werror', '-fno-common']
            if enabled:
                flags += ['-DKWIN_FF_WAIT_SCHEDULER']
            wait = 'compat/firefox/kwin_ff_wait.c'
            relay = 'compat/threads/kwin_threads.c'
            for src in (wait, relay):
                subprocess.run(flags + ['-O2', '-Wconversion', '-Wshadow', '-ffreestanding',
                                         '-mno-red-zone', '-mno-sse', '-mno-sse2', '-mcmodel=kernel',
                                         '-fno-pie', '-fno-stack-protector', '-c', src,
                                         '-o', str(work / 'check.o')], cwd=BASE, check=True)
            sources = ['compat/firefox/tests/wait.c', wait, relay, 'compat/firefox/kwin_ff_handles.c',
                       'kernel/kwin_pe.c', 'kernel/kwin_vm.c', 'kernel/kwin_invoke.c',
                       'kernel/kwin_process.c', 'kernel/kwin_static_tls.c',
                       'kernel/kwin_time.c', 'kernel/kwin_memory.c']
            flags += ['-O1', '-g', '-DKWIN_VM_HOST_TEST', '-fno-omit-frame-pointer',
                      '-fno-pie', '-no-pie']
            if not args.no_sanitize:
                flags += ['-fsanitize=address,undefined', '-fno-sanitize-recover=all']
            subprocess.run(flags + sources + ['-o', str(work / 'wait')], cwd=BASE, check=True)
            env = dict(os.environ, ASAN_OPTIONS='detect_leaks=0:halt_on_error=1',
                       UBSAN_OPTIONS='halt_on_error=1')
            subprocess.run([str(work / 'wait')], cwd=work, env=env, check=True)


if __name__ == '__main__':
    main()
