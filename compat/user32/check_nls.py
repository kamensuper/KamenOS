#!/usr/bin/env python3
"""Check all pinned ordinary slots, not execution of the signed binaries."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/'compat/firefox-acceptance'))
from launch_graph import ReadOnlyPE
from prepare import require,LAUNCHER_CLOSURE

EXPECTED={'GetStringTypeW':0x16c,'LCMapStringEx':0x16d,'CompareStringEx':0x16e,
          'EnumSystemLocalesEx':0x173,'GetUserDefaultLCID':0x170,'GetUserDefaultLangID':0x171,
          'GetUserDefaultLocaleName':0x172,'GetCPInfo':0x175,'GetLocaleInfoEx':0x16f}

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('inputs',type=Path)
    parser.add_argument('--cc',default=os.environ.get('CC','cc'))
    args=parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='kwin-nls-') as name:
        work=Path(name)
        total=0
        with (work/'rows.inc').open('w',encoding='ascii') as f:
            for image in LAUNCHER_CLOSURE:
                pe=ReadOnlyPE(args.inputs/image)
                found=set()
                for dll,symbol in pe.ordinary():
                    op=EXPECTED.get(symbol,0) if dll=='kernel32.dll' else 0
                    if op: found.add(symbol)
                    print('{%s,%s,%d},'%(json.dumps(dll),json.dumps(symbol),op),file=f)
                    total+=1
                expected={'firefox.exe':{'EnumSystemLocalesEx','GetUserDefaultLCID','GetUserDefaultLangID','GetUserDefaultLocaleName'},
                          'msvcp140.dll':{'GetCPInfo','GetLocaleInfoEx','GetStringTypeW','LCMapStringEx','CompareStringEx'}}.get(image,set())
                require(found==expected,'unexpected pinned slots: '+image)
                print('%s: %d NLS names: %s'%(image,len(found),', '.join(sorted(found))),flush=True)
        require(total==806,'changed import count')
        flags=[args.cc,'-std=c11','-I.','-Ikernel','-I'+name,'-Wall','-Wextra','-Werror','-Wpedantic','-fno-common']
        subprocess.run(flags+['-O2','-Wconversion','-Wshadow','-ffreestanding','-fno-pie','-mno-red-zone',
                              '-mno-sse','-mno-sse2','-mcmodel=kernel','-fno-stack-protector',
                              '-c','kernel/kwin_nls.c','-o',str(work/'check.o')],cwd=ROOT,check=True)
        sources=['compat/user32/test_nls.c','kernel/kwin_nls.c','kernel/kwin_vm.c',
                 'kernel/kwin_invoke.c','kernel/kwin_process.c']
        flags+=['-DKWIN_VM_HOST_TEST','-fno-omit-frame-pointer','-fno-pie','-no-pie']
        for variant in (['-O2'],['-O1','-g','-fsanitize=address,undefined','-fno-sanitize-recover=all']):
            subprocess.run(flags+variant+sources+['-o',str(work/'test')],cwd=ROOT,check=True)
            env=dict(os.environ,ASAN_OPTIONS='detect_leaks=0:halt_on_error=1',UBSAN_OPTIONS='halt_on_error=1')
            subprocess.run([str(work/'test')],cwd=ROOT,env=env,check=True)

if __name__=='__main__': main()
