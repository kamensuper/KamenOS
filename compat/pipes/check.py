#!/usr/bin/env python3
"""Independent verifier for the KamenOS Ferry two-address-space diagnostic."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

CASES = ('first', 'private-page', 'repeat')
ROW = re.compile(r'KWIN-PIPE: (\S+) pass cpl=3 rc=0 code=42 vec=128 rip=600000c9 calls=(\d+) reclaimed=1')
VM = re.compile(r'KWIN-PIPE-SWITCH: (\S+) switched=(\d+) observed=(\d+) parent=(\d+) child=(\d+) '
                r'launch=1 inherit=2 retired=2 handles=0')
IO = re.compile(r'KWIN-PIPE-IO: (\S+) sent=(\d+) read=(\d+) stalled=(\d+) broken=2 stale=2 denied=4 '
                r'badptr=1 exit=([0-9a-f]+) vec=(\d+) err=([0-9a-f]+) cr2=([0-9a-f]+) rip=([0-9a-f]+)')

def require(truth, msg):
    if not truth:
        raise ValueError(msg)

def check(lines):
    logs = [re.sub(r'^\[\s*\d+\.\d+\] ', '', x) for x in lines if "KWIN-PIPE" in x]
    require(len(logs) == 10, 'missing or duplicated Ferry records')
    require(logs[-1]=='KWIN-PIPE: summary pass=3 fail=0', 'incomplete Ferry run')
    results = {}
    for i, case in enumerate(CASES):
        row, switch, payload = [pat.fullmatch(x) for pat,x in zip((ROW, VM, IO),logs[i*3:i*3+3])]
        require(row and switch and payload and row[1]==switch[1]==payload[1]==case,
                case+': wrong identity, order, permissions or exit')
        calls=int(row[2])
        switches, observed, parent, child = map(int,switch.groups()[1:])
        sent, received, stalled = map(int,payload.groups()[1:4])
        status=int(payload[5],16)
        vec=int(payload[6])
        err,address,rip=[int(v,16) for v in payload.groups()[6:]]
        require(parent and child and parent+child+1==calls and 0<calls<=512,case+': call accounting')
        require(observed==switches and switches>=2 and not switches%2,case+': unobserved CR3 switch')
        require(sent==received,case+': data loss')
        if case=='private-page':
            require(sent==96 and stalled>=1 and (status,vec,err,address)==(0xc0000005,14,4,0x4b000000)
                    and 0x401000<=rip<0x402000,'wrong child isolation fault')
        else:
            require(sent==2304 and stalled>=24 and switches>=24 and
                    (status,vec,err,address,rip)==(81,0,0,0,0),case+': broken transfer')
        results[case] = dict(parent_exit=42,child_exit=status,confirmed_vm_switches=observed,
                             parent_calls=parent,child_calls=child,bytes_delivered=received,
                             backpressure=stalled,child_fault_vector=vec,reclaimed=True)
    return results

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('serial',type=Path)
    parser.add_argument('--selftest',action='store_true')
    args=parser.parse_args()
    raw=args.serial.read_bytes()
    text=raw.decode('utf-8',errors='replace')
    results=check(text.splitlines())
    controls = []
    if args.selftest:
        controls = [
            re.sub(r'(KWIN-PIPE-SWITCH: first .+)observed=\d+',r'\1observed=0',text,count=1),
            text.replace('read=2304','read=2303',1),
            text.replace('exit=c0000005','exit=0'),
            text.replace('cr2=4b000000','cr2=4b001000'),
            text.replace('inherit=2','inherit=3',1),
            text.replace('badptr=1','badptr=0',1),
            text.replace('denied=4','denied=3',1),
            text.replace('retired=2','retired=1',1),
            text.replace('KWIN-PIPE: repeat pass','KWIN-PIPE: first pass'),
            text.replace('KWIN-PIPE: summary pass=3 fail=0',''),
            re.sub(r'(KWIN-PIPE: private-page pass .+)reclaimed=1',r'\1reclaimed=0',text,count=1),
            text+'\nKWIN-PIPE: summary pass=3 fail=0\n']
        for i,bad in enumerate(controls):
            try:
                check(bad.splitlines())
            except ValueError:
                continue
            raise ValueError('negative control accepted: '+str(i))
    print(json.dumps(dict(passed=True,cases=results,serial_sha256=hashlib.sha256(raw).hexdigest(),
                          negative_controls=len(controls)),indent=2))

if __name__=='__main__':
    try:
        main()
    except (OSError,ValueError) as err:
        sys.exit('Ferry failed: '+str(err))
