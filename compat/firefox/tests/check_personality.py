#!/usr/bin/env python3
"""Verify exactly five pinned import sites plus behavior on a sealed guest VM."""
from pathlib import Path
import argparse
import json
import os
import subprocess
import sys
import tempfile
HERE=Path(__file__).resolve().parent
BASE=HERE.parents[2]
sys.path.insert(0,str(BASE/'compat/firefox-acceptance'))
import prepare
from launch_graph import ReadOnlyPE

EXPECTED={
    ('firefox.exe','kernel32.dll','GetVersionExW'):0x1d2,
    ('firefox.exe','kernel32.dll','GetProductInfo'):0x1d3,
    ('mozglue.dll','kernel32.dll','VerifyVersionInfoW'):0x1d4,
    ('mozglue.dll','api-ms-win-core-sysinfo-l1-2-0.dll','VerSetConditionMask'):0x1d5,
    ('mozglue.dll','api-ms-win-core-processenvironment-l1-1-0.dll','GetEnvironmentVariableA'):0x1d6,
}
def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('inputs',type=Path)
    parser.add_argument('--cc',default=os.getenv('CC','cc'))
    parser.add_argument('--no-sanitize',action='store_true')
    arg=parser.parse_args()
    prepare.verify_prepared(arg.inputs,launcher_closure=True)
    with tempfile.TemporaryDirectory(prefix='kwin-personality-') as td:
        tmp=Path(td)
        seen=[]
        with (tmp/'personality_rows.inc').open('w',encoding='ascii') as out:
            for filename in prepare.LAUNCHER_CLOSURE:
                for dll,symbol in ReadOnlyPE(arg.inputs/filename).ordinary():
                    key=(filename,dll,symbol)
                    code=EXPECTED.get(key,0)
                    if code: seen.append(key)
                    print('{%s,%s,%d},'%(json.dumps(dll),json.dumps(symbol),code),file=out)
        prepare.require(sorted(seen)==sorted(EXPECTED),'unexpected signed import sites')
        flags=[arg.cc,'-std=c11','-I.','-Ikernel','-I'+td,
               '-Wall','-Wextra','-Werror','-Wpedantic','-fno-common']
        src='compat/firefox/kwin_ff_personality.c'
        subprocess.run(flags+['-O2','-Wconversion','-Wshadow','-ffreestanding','-fno-pie',
                         '-mno-red-zone','-mno-sse','-mno-sse2','-mcmodel=kernel','-fno-stack-protector',
                         '-c',src,'-o',str(tmp/'personality.o')],cwd=BASE,check=True)
        flags+=['-O1','-g','-fno-pie','-no-pie','-DKWIN_VM_HOST_TEST','-fno-omit-frame-pointer']
        if not arg.no_sanitize:
            flags+=['-fsanitize=address,undefined','-fno-sanitize-recover=all']
        sources=['compat/firefox/tests/personality.c',src,'compat/profile/kwin_profile.c',
                 'kernel/kwin_vm.c','kernel/kwin_invoke.c','kernel/kwin_process.c']
        subprocess.run(flags+sources+['-o',str(tmp/'personality')],cwd=BASE,check=True)
        subprocess.run([str(tmp/'personality')],cwd=tmp,check=True,
                       env=dict(os.environ,ASAN_OPTIONS='detect_leaks=0:halt_on_error=1',
                                UBSAN_OPTIONS='halt_on_error=1'))
if __name__=='__main__': main()
