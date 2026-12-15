#!/usr/bin/env python3
"""Check all pinned ordinary and delayed slots, not execution of the signed binaries."""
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

ORDINARY={('api-ms-win-core-winrt-string-l1-1-0.dll','WindowsCreateStringReference'):0x179,
          ('api-ms-win-core-winrt-l1-1-0.dll','RoGetActivationFactory'):0x17a}
DELAY={('ole32.dll','CoInitializeEx'):0x17c, ('ole32.dll','CoUninitialize'):0x17d}


def delayed_com(pe):
    rva,size=pe.descriptor(13)
    for i in range(size//32):
        row=pe.n('8I',pe.at(rva+32*i,32))
        if not any(row): return
        require(row[0]==1,'unsupported delay table')
        dll=pe.name(row[1]).lower()
        if dll!='ole32.dll': continue
        for j in range(1024):
            ref,=pe.n('Q',pe.at(row[4]+8*j,8))
            if not ref: break
            require(ref<2**32,'unexpected ordinal')
            yield dll,pe.name(ref+2)
        else: raise ValueError('missing delay import terminator')
    require(not size,'missing delay descriptor terminator')


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('inputs',type=Path)
    parser.add_argument('--cc',default=os.environ.get('CC','cc'))
    args=parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='kwin-winrt-') as name:
        work=Path(name)
        total=0
        with (work/'rows.inc').open('w',encoding='ascii') as f:
            for image in LAUNCHER_CLOSURE:
                pe=ReadOnlyPE(args.inputs/image)
                ordinary=list(pe.ordinary())
                total+=len(ordinary)
                delayed=list(delayed_com(pe))
                found={x for x in ordinary if x in ORDINARY}
                co={x for x in delayed if x in DELAY}
                require(found==(set(ORDINARY) if image=='firefox.exe' else set()),
                        'changed ordinary WinRT imports: '+image)
                require(co==(set(DELAY) if image in ('firefox.exe','mozglue.dll') else set()),
                        'changed delayed COM imports: '+image)
                for table,allowed in ((ordinary,ORDINARY),(delayed,DELAY)):
                    for dll,symbol in table:
                        op=allowed.get((dll,symbol),0)
                        print('{%s,%s,%d},'%(json.dumps(dll),json.dumps(symbol),op),file=f)
                print('%s: %d ordinary WinRT, %d delayed COM, %d other OLE32'%(image,len(found),len(co),
                      len(delayed)-len(co)),flush=True)
        require(total==806,'changed import count')
        flags=[args.cc,'-std=c11','-I.','-Ikernel','-I'+name,'-Wall','-Wextra','-Werror','-Wpedantic','-fno-common']
        subprocess.run(flags+['-O2','-Wconversion','-Wshadow','-ffreestanding','-fno-pie','-mno-red-zone',
                              '-mno-sse','-mno-sse2','-mcmodel=kernel','-fno-stack-protector',
                              '-c','kernel/kwin_winrt.c','-o',str(work/'check.o')],cwd=ROOT,check=True)
        sources=['compat/user32/test_winrt.c','kernel/kwin_winrt.c','kernel/kwin_vm.c',
                 'kernel/kwin_invoke.c','kernel/kwin_process.c']
        flags+=['-DKWIN_VM_HOST_TEST','-fno-omit-frame-pointer','-fno-pie','-no-pie']
        for variant in (['-O2'],['-O1','-g','-fsanitize=address,undefined','-fno-sanitize-recover=all']):
            subprocess.run(flags+variant+sources+['-o',str(work/'test')],cwd=ROOT,check=True)
            env=dict(os.environ,ASAN_OPTIONS='detect_leaks=0:halt_on_error=1',UBSAN_OPTIONS='halt_on_error=1')
            subprocess.run([str(work/'test')],cwd=ROOT,env=env,check=True)

if __name__=='__main__': main()
