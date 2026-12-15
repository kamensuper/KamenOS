#!/usr/bin/env python3
"""Check mozglue's exact PSAPI import and current-VM behavior without PE execution."""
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
    opt = parser.parse_args()
    base = opt.tree.resolve()
    providers = base/'compat/firefox'
    sys.path.insert(0,str(providers/'tests'))
    from check_providers import PIN, normal
    for name,digest in [
        ('client-static.exe','9dac160af05e7cbd794e3d57f712f2d6d51bc8f12211e2d559caaed8ead94d57'),
        ('arith.dll','536f875bda1e2d600c460067d209585718b8bbd5753748d3584bbc80a92b9f52')]:
        if hashlib.sha256((base/'compat/dll/fixtures'/name).read_bytes()).hexdigest()!=digest:
            raise ValueError('wrong loader fixture '+name)
    with tempfile.TemporaryDirectory(prefix='kwin-psapi-') as td:
        tmp=Path(td)
        with (tmp/'psapi_rows.inc').open('w',encoding='ascii') as out:
            for index,name in enumerate(PIN):
                for dll,symbol in normal(opt.inputs.resolve()/name):
                    print('{%s,%s,%d},'%(json.dumps(dll),json.dumps(symbol),index),file=out)
        flags=[opt.cc,'-std=c11','-I.','-Ikernel','-I'+td,'-I'+str(HERE.parent),'-I'+str(providers),
               '-Wall','-Wextra','-Wpedantic','-Werror','-fno-common']
        src=HERE.parent/'kwin_ff_psapi.c'
        subprocess.run(flags+['-O2','-Wshadow','-Wconversion','-ffreestanding','-fno-pie',
                           '-mno-red-zone','-mno-sse','-mno-sse2','-mcmodel=kernel',
                           '-fno-stack-protector','-Wframe-larger-than=1536',
                           '-c',src,'-o',tmp/'provider.o'],cwd=base,check=True)
        sources=[HERE/'psapi.c',src,'kernel/kwin_bridge.S','kernel/kwin_pe.c','kernel/kwin_vm.c',
                 'kernel/kwin_invoke.c','kernel/kwin_process.c','compat/dll/kwin_link.c',
                 'compat/dll/kwin_dll.c','compat/dll/kwin_dll_vm.c']
        flags+=['-O1','-g','-fno-pie','-no-pie','-DKWIN_VM_HOST_TEST','-fno-omit-frame-pointer']
        if not opt.no_sanitize:
            flags+=['-fsanitize=address,undefined','-fno-sanitize-recover=all']
        subprocess.run(flags+sources+['-o',tmp/'test'],cwd=base,check=True)
        subprocess.run([tmp/'test'],cwd=base,check=True,
                       env=dict(os.environ,ASAN_OPTIONS='halt_on_error=1:detect_leaks=0',
                                UBSAN_OPTIONS='halt_on_error=1'))


if __name__=='__main__':
    main()
