#!/usr/bin/env python3
"""Prove signed Firefox.exe startup and its expected stop, not a browser window.

Use --capture-only for a debugging run, --verify-capture to turn its full
evidence into a report and --replay to verify the report. Raw entry.log
contains third-party instruction bytes; do not redistribute it.
"""
import argparse
import hashlib
import json
import mmap
import os
from pathlib import Path
import boot_firefox as base
from boot_firefox import boot_guest,prepare,identity,serial,require

HERE=Path(__file__).resolve().parent
FILTER=(base.BLOCKED_FILTER.rsplit(',',1)[0]+',0x60006000..0x60015fff,0x60001000..0x60005fff,'
        '0x4e000000..0x4effffff')

def options():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('iso',type=Path)
    p.add_argument('out',type=Path)
    p.add_argument('--release',type=Path,required=True)
    p.add_argument('--inputs',type=Path,required=True)
    p.add_argument('--rdrand',action='store_true')
    p.add_argument('--uefi',action='store_true')
    p.add_argument('--ovmf-code',type=Path,default=os.getenv('OVMF_CODE','/usr/share/OVMF/OVMF_CODE_4M.fd'))
    p.add_argument('--ovmf-vars',type=Path,default=os.getenv('OVMF_VARS','/usr/share/OVMF/OVMF_VARS_4M.fd'))
    g=p.add_mutually_exclusive_group()
    g.add_argument('--replay',action='store_true')
    g.add_argument('--capture-only',action='store_true')
    g.add_argument('--verify-capture',action='store_true')
    return p.parse_args()

def capture(opts):
    prepare.verify_signed(opts.release)
    source=identity.inside(opts.iso,opts.inputs,closure=True,scheduled=True)
    with opts.iso.open('rb') as f,mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ) as disc:
        off,size=identity.reader_fs.iso_file(disc,b'KAMENOS.ELF;1')
        kernel=disc[off:off+size]
    marker=b'kwin-ff-exe\0'
    at=kernel.find(marker)
    require(hashlib.sha256(kernel).hexdigest()==source['kernel_sha256'] and
            at>=0 and kernel.count(marker)==1 and
            [flags for low,high,flags,_ in identity.elf_loads(kernel)
             if low<=at and at+len(marker)<=high]==[4],
            'expected a unique read-only EXE command in the authenticated kernel')
    source['exe_command_elf_offset']=at
    from exe_trace import core_bytes,DRIVER
    driver=bytearray([0xcc]*4096)
    for a,b in core_bytes().items():
        driver[a-DRIVER]=b
    for i in (0,0x100,0x150):
        driver[i+77:i+79]=b'\x0f\x0b'
    pos=kernel.find(driver)
    require(pos>=0 and kernel.count(driver)==1 and
            [flags for low,high,flags,_ in identity.elf_loads(kernel)
             if low<=pos and pos+len(driver)<=high]==[4],
            'expected a unique read-only EXE driver matching the independent layout')
    source['exe_driver_sha256']=hashlib.sha256(driver).hexdigest()
    wrapper=HERE/'trace-quad.sh'
    expected='#!/bin/sh\nexec qemu-system-x86_64 -d in_asm,cpu,nochain -D entry.log -dfilter '+repr(FILTER)+' "$@"\n'
    require(wrapper.read_text()==expected and os.access(wrapper,os.X_OK),
            'wrong QEMU filter or missing executable bit')
    if opts.replay or opts.verify_capture:
        return source
    d=opts.out.resolve()
    require(not d.exists(),'fresh private output directory required')
    d.mkdir(mode=0o700,parents=True)
    args=argparse.Namespace(iso=opts.iso,out=d,qemu=str(wrapper),
            ovmf_code=opts.ovmf_code if opts.uefi else None,
            ovmf_vars=opts.ovmf_vars if opts.uefi else None,ram=512,
            cpu=base.cpu_name(True,opts.rdrand),diagnostic=True,protect=True,
            no_input=False,timeout=120,checker=Path(serial.__file__))
    record=dict(passed=False,schema=1)
    try:
        boot_guest.perform(args,record)
    finally:
        (d/'boot.json').write_text(json.dumps(record,indent=2,sort_keys=True)+'\n')
    return source

def verify(opts,source):
    from exe_log import replay
    manifest=opts.out/'exe.json'
    proof=replay(opts.iso,opts.out,opts.inputs,source,'uefi' if opts.uefi else 'bios',opts.rdrand,FILTER)
    if opts.replay:
        require(proof==json.loads(manifest.read_text()),'replay report differs')
    else:
        with manifest.open('x') as out:
            out.write(json.dumps(proof,indent=2,sort_keys=True)+'\n')
    print(f"{proof['firmware']}: {proof['stage']}; {proof['trace']['signed_calls']} DllMain calls; "
          f"{len(proof['rejected'])} negative controls rejected. Not a browser session.")

def main():
    opts=options()
    source=capture(opts)
    if opts.capture_only:
        print('Captured diagnostic only; not verified and not a browser launch.')
        return
    verify(opts,source)

if __name__=='__main__':
    main()
