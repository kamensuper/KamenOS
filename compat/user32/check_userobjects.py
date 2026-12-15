#!/usr/bin/env python3
"""Verify pinned USER32 delay names as data; test the shared broker, not Firefox execution."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/'compat/firefox-acceptance'))
from prepare import require,LAUNCHER_CLOSURE,XUL

def user32(path):
    data=path.read_bytes()
    expected=XUL if path.name=='xul.dll' else LAUNCHER_CLOSURE[path.name][1]
    require(hashlib.sha256(data).hexdigest()==expected,'unverified image: '+path.name)
    def read(fmt,n):
        return struct.unpack_from('<'+fmt,data,n)
    pe=read('I',60)[0]
    opt=pe+24
    require(read('IH',pe)==(0x4550,0x8664) and read('H',opt)==(0x20b,), 'expected AMD64 PE32+')
    first=opt+read('H',pe+20)[0]
    sections=[read('III',first+40*i+12) for i in range(read('H',pe+6)[0])]
    def at(rva,n):
        for base,size,start in sections:
            if base<=rva and rva+n<=base+size:
                require(start+rva-base+n<=len(data),'file range')
                return start+rva-base
        raise ValueError('not file backed')
    def string(rva):
        start=at(rva,1)
        end=data.index(b'\0',start,start+2048)
        at(rva,end+1-start)
        return data[start:end].decode('ascii')
    result=[]
    for slot in (1,13):
        rva,size=read('II',opt+112+slot*8)
        if not (rva or size): continue
        delay=slot==13
        width=32 if delay else 20
        for i in range(size//width):
            row=read('8I' if delay else '5I',at(rva+i*width,width))
            if not any(row): break
            if string(row[1] if delay else row[3]).lower()!='user32.dll': continue
            require(delay and row[0]==1,'unexpected ordinary USER32 descriptor or attributes')
            table=row[4]
            for j in range(512):
                lookup=read('Q',at(table+j*8,8))[0]
                if not lookup: break
                require(lookup<2**32,'unexpected ordinal')
                result.append(string(lookup+2))
            else: raise ValueError('missing lookup terminator')
        else: raise ValueError('missing module terminator')
    return result

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('inputs',type=Path)
    p.add_argument('--xul',type=Path,help='optional original core/xul.dll from same release')
    p.add_argument('--cc',default=os.environ.get('CC','cc'))
    args=p.parse_args()
    expected={'firefox.exe':9,'mozglue.dll':2,'xul.dll':209}
    files=[args.inputs/n for n in LAUNCHER_CLOSURE]
    if args.xul:
        require(args.xul.name=='xul.dll','expected core/xul.dll')
        files.append(args.xul)
    allowed={'GetProcessWindowStation':0x176,'GetThreadDesktop':0x177,'GetUserObjectInformationW':0x178}
    with tempfile.TemporaryDirectory(prefix='kwin-user32-') as name:
        work=Path(name)
        with (work/'rows.inc').open('w',encoding='ascii') as f:
            for path in files:
                names=user32(path)
                require(len(names)==len(set(names))==expected.get(path.name,0),path.name+' changed delay set')
                if path.name=='firefox.exe': require(set(allowed)<=set(names),'missing desktop imports')
                if path.name=='mozglue.dll':
                    require(set(names)=={'DefWindowProcW','PeekMessageW'},'mozglue changed')
                if path.name=='xul.dll':
                    require({'RegisterClassW','GetClassInfoW','GetClassWord','GetClassLongPtrW',
                             'FindWindowExW','CreateWindowExW','GetThreadDesktop','GetUserObjectInformationW',
                             'DispatchMessageW','PeekMessageW','DestroyWindow'}<=set(names),'XUL changed')
                print('%s: %d delayed USER32 slots (%d read-only object matches)'%
                      (path.name,len(names),len(set(allowed)&set(names))),flush=True)
                for symbol in names:
                    print('{%s,%d},'%(json.dumps(symbol),allowed.get(symbol,0)),file=f)
        flags=[args.cc,'-std=c11','-I.','-Ikernel','-I'+name,'-Wall','-Wextra','-Werror','-Wpedantic','-fno-common']
        subprocess.run(flags+['-O2','-Wconversion','-Wshadow','-ffreestanding','-fno-pie','-mno-red-zone',
                              '-mno-sse','-mno-sse2','-mcmodel=kernel','-fno-stack-protector',
                              '-c','kernel/kwin_userobjects.c','-o',str(work/'check.o')],cwd=ROOT,check=True)
        sources=['compat/user32/test_userobjects.c','kernel/kwin_userobjects.c','kernel/kwin_vm.c',
                 'kernel/kwin_invoke.c','kernel/kwin_process.c']
        flags+=['-DKWIN_VM_HOST_TEST','-fno-omit-frame-pointer','-fno-pie','-no-pie']
        for variant in (['-O2'],['-O1','-g','-fsanitize=address,undefined','-fno-sanitize-recover=all']):
            subprocess.run(flags+variant+sources+['-o',str(work/'test')],cwd=ROOT,check=True)
            env=dict(os.environ,ASAN_OPTIONS='detect_leaks=0:halt_on_error=1',UBSAN_OPTIONS='halt_on_error=1')
            subprocess.run([str(work/'test')],cwd=work,env=env,check=True)

if __name__=='__main__': main()
