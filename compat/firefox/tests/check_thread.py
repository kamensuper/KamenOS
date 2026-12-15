#!/usr/bin/env python3
"""Check exact Win64 scheduled thread imports and real relay transitions."""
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
    parser.add_argument('--pool', action='store_true', help='also validate the guarded pool handoff')
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='kwin-ff-thread-') as name:
        work = Path(name)
        hosts = {
            'kernel32.dll':{'CreateThread':0x340,'ResumeThread':0x2ed,'ExitThread':0x341,'GetThreadContext':0x32d},
            'api-ms-win-core-processthreads-l1-1-0.dll':{'CreateThread':0x340,'ResumeThread':0x2ed,'SuspendThread':0x2ee},
            'api-ms-win-core-processthreads-l1-1-1.dll':{'GetThreadContext':0x32d},
            'api-ms-win-core-libraryloader-l1-2-0.dll':{'DisableThreadLibraryCalls':0x2ef},
            'api-ms-win-crt-runtime-l1-1-0.dll':{'_beginthreadex':0x2de,'_endthreadex':0x2df}}
        with (work / 'thread_rows.inc').open('w', encoding='ascii') as out:
            for i, image in enumerate(PIN):
                for dll, symbol in normal(args.inputs.resolve() / image):
                    allow = hosts.get(dll,{}).get(symbol,0)
                    print('{%s,%s,%d,%d},' % (json.dumps(dll), json.dumps(symbol), allow, i), file=out)
        fixture=BASE / 'compat/tls/fixtures'
        subprocess.run(['sha256sum','-c','--quiet','SHA256SUMS'],cwd=fixture,check=True)
        flags = [args.cc, '-std=c11', '-I.', '-Ikernel', '-I'+name, '-Wall', '-Wextra',
                 '-Wpedantic', '-Werror', '-fno-common', '-DKWIN_FF_WAIT_SCHEDULER']
        primary=['compat/firefox/kwin_ff_thread.c','compat/threads/kwin_threads.c','kernel/kwin_static_tls.c']
        if args.pool:
            flags += ['-DKWIN_FF_POOL_ENABLED']
            primary.append('compat/firefox/kwin_ff_pool.c')
        for c in primary:
            subprocess.run(flags + ['-O2','-Wconversion','-Wshadow','-ffreestanding',
                                     '-mno-red-zone','-mno-sse','-mno-sse2','-mcmodel=kernel',
                                     '-fno-pie','-fno-stack-protector','-c',c,
                                     '-o',str(work/'check.o')],cwd=BASE,check=True)
        sources=primary+['compat/firefox/tests/thread.c','compat/firefox/kwin_ff_handles.c',
            'compat/firefox/kwin_ff_local.c','compat/firefox/kwin_ff_wait.c',
            'compat/firefox/kwin_crtstrings.c','compat/firefox/kwin_crtlocale.c',
            'kernel/kwin_pe.c','kernel/kwin_vm.c','kernel/kwin_invoke.c',
            'kernel/kwin_process.c','kernel/kwin_time.c','kernel/kwin_memory.c']
        flags += ['-O1','-g','-DKWIN_VM_HOST_TEST','-fno-omit-frame-pointer',
                  '-fno-pie','-no-pie','-ffunction-sections','-fdata-sections','-Wl,--gc-sections']
        if not args.no_sanitize:
            flags += ['-fsanitize=address,undefined', '-fno-sanitize-recover=all']
        subprocess.run(flags+sources+['-o',str(work/'thread')],cwd=BASE,check=True)
        env=dict(os.environ,ASAN_OPTIONS='detect_leaks=0:halt_on_error=1',UBSAN_OPTIONS='halt_on_error=1')
        subprocess.run([str(work/'thread'),str(fixture)],cwd=work,env=env,check=True)


if __name__ == '__main__':
    main()
