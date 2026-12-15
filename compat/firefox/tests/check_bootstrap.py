#!/usr/bin/env python3
"""Check five signed Firefox images' NT bootstrap imports and current-VM behavior without PE execution."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
BASE = HERE.parents[2]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('inputs',type=Path)
    parser.add_argument('--tree',type=Path,default=BASE)
    parser.add_argument('--cc',default=os.getenv('CC','cc'))
    parser.add_argument('--no-sanitize',action='store_true')
    parser.add_argument('--no-entropy',action='store_true')
    opt = parser.parse_args()
    base = opt.tree.resolve()
    providers = base/'compat/firefox'
    sys.path.insert(0,str(providers/'tests'))
    from check_providers import PIN, normal
    PIN.update({
        'msvcp140.dll': ('7c26614e1d733892c2deac7e245ce115504b1d80592dd0a01b08e3e5a55f89ca', 185, 14),
        'vcruntime140.dll': ('d1f4225df2cd877dbf130d5668a021dce3f94118455ff5ec952061c30afc9ce7', 35, 6),
        'vcruntime140_1.dll': ('a7146c08f89fe5b04541ab507cdb59ff7b44534d4ba3c668a426c6450a03434e', 27, 5),
    })
    api = ('NtQueryVirtualMemory NtReadVirtualMemory RtlNtStatusToDosError RtlQueryPerformanceCounter '
           'ReadProcessMemory VirtualAllocEx VirtualFreeEx VirtualProtectEx IsBadReadPtr GetSystemInfo '
           'GetNativeSystemInfo GetCurrentProcessorNumber FlushProcessWriteBuffers RtlPcToFileHeader '
           'EncodePointer DecodePointer InitializeSListHead InterlockedPushEntrySList InterlockedFlushSList '
           'GetCurrentPackageFullName LocalFree QueryUnbiasedInterruptTime QueryUnbiasedInterruptTimePrecise '
           'GetSystemTimePreciseAsFileTime FlushInstructionCache').split()
    allow = {'ntdll.dll':api[:4], 'kernel32.dll':api[4:21]+api[23:]}
    for lib,slot in [('sysinfo-l1-1-0',9), ('util-l1-1-0',14), ('interlocked-l1-1-0',16),
                     ('heap-l2-1-0',20), ('realtime-l1-1-0',21), ('realtime-l1-1-1',22),
                     ('processthreads-l1-1-1',24)]:
        allow['api-ms-win-core-'+lib+'.dll'] = [api[slot]]
    for name,digest in [
        ('client-static.exe','9dac160af05e7cbd794e3d57f712f2d6d51bc8f12211e2d559caaed8ead94d57'),
        ('arith.dll','536f875bda1e2d600c460067d209585718b8bbd5753748d3584bbc80a92b9f52')]:
        if hashlib.sha256((base/'compat/dll/fixtures'/name).read_bytes()).hexdigest()!=digest:
            raise ValueError('wrong loader fixture '+name)
    with tempfile.TemporaryDirectory(prefix='kwin-bootstrap-') as td:
        tmp=Path(td)
        with (tmp/'boot_rows.inc').open('w',encoding='ascii') as out:
            for index,name in enumerate(PIN):
                for dll,symbol in normal(opt.inputs.resolve()/name):
                    expected=0x2a0+api.index(symbol) if symbol in allow.get(dll,()) else 0
                    print('{%s,%s,%d,%d},'%(json.dumps(dll),json.dumps(symbol),index,expected),file=out)
        flags=[opt.cc,'-std=c11','-I.','-Ikernel','-I'+td,'-I'+str(HERE.parent),'-I'+str(providers),
               '-Wall','-Wextra','-Wpedantic','-Werror','-fno-common']
        src=HERE.parent/'kwin_ff_bootstrap.c'
        subprocess.run(flags+['-O2','-Wshadow','-Wconversion','-ffreestanding','-fno-pie',
                           '-mno-red-zone','-mno-sse','-mno-sse2','-mcmodel=kernel',
                           '-fno-stack-protector','-Wframe-larger-than=1536',
                           '-c',src,'-o',tmp/'provider.o'],cwd=base,check=True)
        sources=[HERE/'bootstrap.c',src,'kernel/kwin_memory.c','kernel/kwin_time.c','kernel/kwin_bridge.S','kernel/kwin_pe.c','kernel/kwin_vm.c',
                 'kernel/kwin_invoke.c','kernel/kwin_process.c','compat/dll/kwin_link.c',
                 'compat/dll/kwin_dll.c','compat/dll/kwin_dll_vm.c']
        flags+=['-O1','-g','-fno-pie','-no-pie','-DKWIN_VM_HOST_TEST','-fno-omit-frame-pointer']
        if opt.no_entropy:
            flags += ['-DKWIN_GUARD_DENY_RDRAND']
        if not opt.no_sanitize:
            flags+=['-fsanitize=address,undefined','-fno-sanitize-recover=all']
        subprocess.run(flags+sources+['-o',tmp/'test'],cwd=base,check=True)
        subprocess.run([tmp/'test'],cwd=base,check=True,
                       env=dict(os.environ,ASAN_OPTIONS='halt_on_error=1:detect_leaks=0',
                                UBSAN_OPTIONS='halt_on_error=1'))


if __name__=='__main__':
    main()
