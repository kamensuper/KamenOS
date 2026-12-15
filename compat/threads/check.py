#!/usr/bin/env python3
"""Check real Relay serial traces, independently of earlier KWIN markers."""
from pathlib import Path
import argparse
import hashlib
import json
import re
import sys

CASES = ('first', 'bad-handles', 'guard', 'watchdog', 'repeat')
ROW = re.compile(r'KWIN-THREAD: (\S+) pass cpl=3 rc=(\d+) code=(\d+) vec=(\d+) '
                 r'err=([0-9a-f]+) cr2=([0-9a-f]+) rip=([0-9a-f]+) calls=(\d+) reclaimed=1')
STATS = re.compile(r'KWIN-THREAD-STATS: (\S+) switches=(\d+) timer=(\d+) waits=(\d+) wakes=(\d+) '
                   r'expired=(\d+) signals=(\d+) worker=(\d+) handles=(\d+) stale=(\d+) denied=(\d+)')

def require(condition, msg):
    if not condition:
        raise ValueError(msg)

def check(lines):
    logs = [re.sub(r'^\[\s*\d+\.\d+\] ', '', line) for line in lines if "KWIN-THREAD" in line]
    require(len(logs) == 11, "missing or extra Relay record")
    require(logs[-1] == "KWIN-THREAD: summary pass=5 fail=0", "no complete Relay summary")
    out = {}
    for i, case in enumerate(CASES):
        row, values = ROW.fullmatch(logs[i*2]), STATS.fullmatch(logs[i*2+1])
        require(row and values and row[1] == values[1] == case, case+": wrong/order/malformed")
        rc, code, vec, err, addr, rip, calls = [
            int(v,16 if i in (3,4,5) else 10) for i,v in enumerate(row.groups()[1:])]
        switches, timer, waits, wakes, expired, signals, worker, handles, stale, denied = [
            int(v) for v in values.groups()[1:]]
        require(0 < calls <= 512 and switches >= timer, case+": invalid accounting")
        if case in ("first","repeat","bad-handles"):
            require((rc,code,vec,err,addr,rip,handles) == (0,42,128,0,0,0x600000c9,0),
                    case+": invalid exit")
            if case == "bad-handles":
                require((switches,waits,wakes,expired,signals,worker,stale,denied) ==
                        (0,0,0,0,0,0,3,1), "missing negative handle coverage")
            else:
                require(timer >= 10 and waits == wakes+1 and wakes > 0 and
                        (expired,signals,worker,stale,denied) == (1,33,73,0,0),
                        case+": missing preemption or event exchange")
        else:
            require(0x401000 <= rip < 0x402000 and switches > 0 and
                    (code,expired,signals,worker,handles,stale,denied) == (0,1,0,259,3,0,0),
                    case+": missing worker control")
            if case == "guard":
                require((rc,vec,err,addr) == (1,14,6,0x6efeffff), "wrong guard fault")
            else:
                require((rc,vec,err,addr) == (3,32,0,0), "wrong watchdog stop")
        out[case] = dict(calls=calls, switches=switches, preemptions=timer, waits=waits,
                         wakes=wakes, worker_code=worker, observed_vector=vec, reclaimed=True)
    return out

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("serial", type=Path)
    parser.add_argument("--selftest",action="store_true",help="also reject mutated controls")
    args = parser.parse_args()
    raw = args.serial.read_bytes()
    text = raw.decode("utf-8",errors="replace")
    checked = check(text.splitlines())
    if args.selftest:
        controls = [
            re.sub(r'timer=\d+', 'timer=0',text,count=1),
            text.replace('worker=73','worker=0',1),
            text.replace('cr2=6efeffff','cr2=6efefffe',1),
            text.replace('KWIN-THREAD: watchdog pass','KWIN-THREAD: watchdog FAIL'),
            text.replace('KWIN-THREAD: guard pass','KWIN-THREAD: first pass'),
            text.replace('KWIN-THREAD: summary pass=5 fail=0',''),
            text.replace('stale=3 denied=1','stale=3 denied=0',1),
            re.sub(r'(KWIN-THREAD: first pass .+)reclaimed=1',r'\1reclaimed=0',text,count=1),
            text + "\nKWIN-THREAD: summary pass=5 fail=0\n"]
        for n,bad in enumerate(controls):
            try:
                check(bad.splitlines())
            except ValueError:
                continue
            raise ValueError('negative control accepted: '+str(n))
    print(json.dumps(dict(cases=checked,serial_sha256=hashlib.sha256(raw).hexdigest(),
                          passed=True, negative_controls=len(controls) if args.selftest else 0),indent=2))

if __name__ == '__main__':
    try:
        main()
    except (OSError,ValueError) as err:
        sys.exit("Relay failed: " + str(err))
