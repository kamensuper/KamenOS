#!/usr/bin/env python3
"""Offline BIOS/UEFI smoke test for Surface.exe, *not* Firefox."""
import argparse
import json
import mmap
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time

from PIL import Image
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'gui-test'))
import boot_gui as gui
from surface_embed import validate
from boot_gui import require,digest

STATES=[('OPEN',(25,114,196)),('CLICK',(0,143,102)),('SPACE',(170,69,32))]
def pixels(path,idx):
    with Image.open(path) as frame:
        img=frame.convert('RGB')
    require(img.size==(1024,768),'wrong frame geometry')
    accent=STATES[idx][1]
    expected=2*224*72+(544-80*idx)*24
    count=gui.color_count(img,accent)
    require(expected-128<=count<=expected+16,f'wrong color area: {count} vs {expected}')
    # Locate left 224 x 72 panel independently of theme/window offsets.
    y0=min(y for y in range(260,475) if img.getpixel((330,y))==accent)
    x0=min(x for x in range(180,460) if img.getpixel((x,y0+10))==accent)
    require(img.getpixel((x0+223,y0+71))==accent,'left panel incomplete')
    require(img.getpixel((x0+288,y0))==accent and img.getpixel((x0+288+223,y0+71))==accent,
            'second panel incomplete')
    xbar=x0-16+80*idx
    require(img.getpixel((xbar,y0+124))==accent and img.getpixel((xbar-1,y0+124))!=accent,
            'application clip boundary incorrect')
    title=img.crop((x0-16,y0-100,x0+245,y0-60))
    glyphs=gui.color_count(title,(18,31,53))
    require(glyphs>350,'missing title glyphs')
    return {'sha256':digest(path),'panel_xy':[x0,y0],'accent_pixels':count,'title_ink':glyphs}

def check(serial,uefi):
    lines=[gui.TIMESTAMP.sub('',gui.OVMF.sub('',s.rstrip('\r'))) for s in serial.decode('utf-8','replace').split('\n')]
    require(not any(re.search('panic|triple fault|fatal exception|SURFACE-FAIL',s,re.I) for s in lines),'guest fault')
    require(any('KamenOS ' in s and 'starting, firmware: '+('UEFI' if uefi else 'legacy BIOS') in s for s in lines),
            'wrong firmware')
    require('cmdline: "kwin-probe kwin-protect kwin-gui"' in lines and
            'KWIN: protections pass=2 fail=0' in lines and lines.count(gui.SHUTDOWN)==1,
            'missing M1 checks or shutdown')
    markers=[s for s in lines if s.startswith('KWIN-GUI')]
    events=[gui.STARTED]+[gui.STDOUT+'SURFACE-'+s for s in ['OPEN','CLICK','SPACE','QUIT']]
    require(markers[:-3]==events,'wrong window lifecycle: '+repr(markers))
    end=gui.EXIT.fullmatch(markers[-3])
    require(end and int(end[1])==42 and re.fullmatch('KWIN-GUI: lifecycle depth=0 peak=[1-9][0-9]? cancelled=0',markers[-2]),
            'not a clean CPL3 exit')
    counts=gui.COUNTS.fullmatch(markers[-1])
    require(counts,'missing window counters')
    create,show,paint,ninput,close,dispatch,rejected,dropped=map(int,counts.groups())
    require(create==show==close==1 and paint>=3 and ninput>=2 and dispatch>=5 and rejected==dropped==0,
            'wrong window activity')
    return {'cpl':3,'code':42,'calls':int(end[3]),'live_repaints':paint,
            'input':ninput,'rejected':rejected,'dropped':dropped}

def run(opts,report):
    iso=opts.iso.resolve(strict=True)
    out=opts.out.resolve()
    out.mkdir(parents=True,exist_ok=False)
    payload=opts.app.read_bytes()
    imports=validate(payload)
    with iso.open('rb') as f, mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ) as disc:
        off=disc.find(payload)
        require(off>=0 and disc.find(payload,off+1)<0,'PE not embedded exactly once')
    report.update(iso_sha256=digest(iso),app_sha256=digest(opts.app),app_offset=off,
                  imports={k:sorted(v) for k,v in imports.items()},cpu='qemu64',ram_mib=512,
                  firmware='uefi' if opts.uefi else 'bios',nic=False,guest_disks=0,screenshots={},
                  firefox='not tested',test='Win64 Surface.exe',passed=False)
    args=['qemu-system-x86_64','-M','q35','-accel','tcg','-cpu','qemu64','-smp','1','-m','512',
          '-boot','d','-display','none','-vga','std','-nic','none','-monitor','none','-qmp','stdio',
          '-no-reboot','-serial','file:serial.log','-drive',
          'if=ide,index=2,media=cdrom,format=raw,readonly=on,file='+str(iso).replace(',',',,')]
    if opts.uefi:
        code=Path(os.environ['OVMF_CODE']).resolve(strict=True)
        tpl=Path(os.environ['OVMF_VARS']).resolve(strict=True)
        report.update(code_sha256=digest(code),vars_sha256=digest(tpl))
        shutil.copyfile(tpl,out/'guest-vars.fd')
        args.extend(['-drive','if=pflash,format=raw,unit=0,readonly=on,file='+str(code).replace(',',',,'),
                     '-drive','if=pflash,format=raw,unit=1,file=guest-vars.fd'])
    p=m=None
    log=out/'serial.log'
    def expect(needle):
        due=time.monotonic()+80
        while time.monotonic()<due:
            text=log.read_text(errors='replace') if log.exists() else ''
            if re.search('PANIC:|CPU exception |triple fault|SURFACE-FAIL|KWIN-GUI: .*failed',text):
                raise RuntimeError('guest failure: '+text[-450:])
            if needle in text: return
            require('KWIN-GUI: counts' not in text and p.poll() is None,'early exit: '+text[-450:])
            time.sleep(.04)
        raise TimeoutError(needle)
    try:
        with (out/'qemu.log').open('wb') as err:
            p=subprocess.Popen(args,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=err,cwd=out)
        m=gui.Monitor(p)
        report['qemu']=m.version
        for idx,(event,_) in enumerate(STATES):
            if idx==1: gui.tap(m)
            elif idx==2: m.key('spc',hold=70)
            expect(gui.STDOUT+'SURFACE-'+event)
            time.sleep(.32)
            path=out/(event.lower()+'.png')
            m.shot(path)
            report['screenshots'][event]=pixels(path,idx)
        m.key('alt','f4',hold=90)
        expect('KWIN-GUI: counts')
        time.sleep(.5)
        m.shot(out/'desktop.png')
        m.key('ctrl','alt','t',hold=90)
        time.sleep(.8)
        m.line('poweroff')
        require(p.wait(timeout=20)==0,'QEMU exit status')
        report['checks']=check(log.read_bytes(),opts.uefi)
        require(digest(iso)==report['iso_sha256'],'ISO changed while running')
        report.update(serial_sha256=digest(log),passed=True)
    finally:
        if p and p.poll() is None:
            try:
                if m: m.cmd('quit')
                else: p.terminate()
                p.wait(timeout=5)
            except Exception:
                if p.poll() is None: p.kill(); p.wait(timeout=5)
        (out/'report.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('iso',type=Path)
    parser.add_argument('out',type=Path)
    parser.add_argument('--app',type=Path,default=HERE.parents[1]/'build/kwin-surface/Surface.exe')
    parser.add_argument('--uefi',action='store_true')
    report={}
    run(parser.parse_args(),report)
    print(json.dumps(report,indent=2,sort_keys=True))
