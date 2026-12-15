#!/usr/bin/env python3
"""Verify exactly three pinned DLL search sites plus behavior on a sealed guest VM."""
from pathlib import Path
import argparse
import hashlib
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
    ('firefox.exe','kernel32.dll','SetDefaultDllDirectories'):0x1dd,
    ('firefox.exe','kernel32.dll','SetDllDirectoryW'):0x1de,
    ('msvcp140.dll','kernel32.dll','AreFileApisANSI'):0x1df,
}
def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('inputs',type=Path)
    parser.add_argument('--cc',default=os.getenv('CC','cc'))
    parser.add_argument('--no-sanitize',action='store_true')
    arg=parser.parse_args()
    prepare.verify_prepared(arg.inputs,launcher_closure=True)
    with tempfile.TemporaryDirectory(prefix='kwin-search-') as td:
        tmp=Path(td)
        seen=[]
        data=(BASE/'compat/dll/fixtures/arith.dll').read_bytes()
        prepare.require(hashlib.sha256(data).hexdigest()=='536f875bda1e2d600c460067d209585718b8bbd5753748d3584bbc80a92b9f52',
                        'unexpected in-tree inert DLL fixture')
        (tmp/'search_fixture.inc').write_text(','.join(map(str,data)),encoding='ascii')
        with (tmp/'search_rows.inc').open('w',encoding='ascii') as out:
            for filename in prepare.LAUNCHER_CLOSURE:
                for dll,symbol in ReadOnlyPE(arg.inputs/filename).ordinary():
                    key=(filename,dll,symbol)
                    code=EXPECTED.get(key,0)
                    if code: seen.append(key)
                    print('{%s,%s,%d},'%(json.dumps(dll),json.dumps(symbol),code),file=out)
        prepare.require(sorted(seen)==sorted(EXPECTED),'unexpected signed import sites')
        flags=[arg.cc,'-std=c11','-I.','-Ikernel','-I'+td,
               '-Wall','-Wextra','-Werror','-Wpedantic','-fno-common']
        src='compat/firefox/kwin_ff_search.c'
        subprocess.run(flags+['-O2','-Wconversion','-Wshadow','-ffreestanding','-fno-pie',
                         '-mno-red-zone','-mno-sse','-mno-sse2','-mcmodel=kernel','-fno-stack-protector',
                         '-c',src,'-o',str(tmp/'search.o')],cwd=BASE,check=True)
        flags+=['-O1','-g','-fno-pie','-no-pie','-DKWIN_VM_HOST_TEST','-fno-omit-frame-pointer']
        if not arg.no_sanitize:
            flags+=['-fsanitize=address,undefined','-fno-sanitize-recover=all']
        sources=['compat/firefox/tests/search.c',src,'compat/profile/kwin_profile.c',
                 'kernel/kwin_vm.c','kernel/kwin_invoke.c','kernel/kwin_process.c',
                 'kernel/kwin_pe.c','compat/dll/kwin_link.c','compat/dll/kwin_dll.c',
                 'compat/dll/kwin_dll_vm.c']
        subprocess.run(flags+sources+['-o',str(tmp/'search')],cwd=BASE,check=True)
        subprocess.run([str(tmp/'search')],cwd=tmp,check=True,
                       env=dict(os.environ,ASAN_OPTIONS='detect_leaks=0:halt_on_error=1',
                                UBSAN_OPTIONS='halt_on_error=1'))
if __name__=='__main__': main()
