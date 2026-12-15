#!/usr/bin/env python3
"""Check M4 callback markers, order, and recovery. No claims of boot authenticity."""
from pathlib import Path
import argparse
import hashlib
import json
import re
import sys

EXPECTED=(
    "KWIN-LIFE: begin",
    "KWIN-LIFE: dependency pass cpl=3 trace=BCXcb callbacks=4 exe=1 forwarded=1 tls-live=0",
    "KWIN-LIFE: refusal pass cpl=3 trace=BRru callbacks=4 exe=0 forwarded=0 tls-live=0",
    "KWIN-LIFE: repeat pass cpl=3 trace=BCXcb callbacks=4 exe=1 forwarded=1 tls-live=0",
    "KWIN-LIFE: summary pass=3 fail=0",
)
STAMP=re.compile(r"^\[ *\d+\.\d{3}\] ")


def inspect(raw):
    lines=[STAMP.sub("",line) for line in raw.decode("utf-8","replace").splitlines()]
    result=[(i,line) for i,line in enumerate(lines) if "KWIN-LIFE:" in line]
    errors=[]
    if tuple(line for i,line in result)!=EXPECTED:
        errors.append("missing, reordered, extra or failing DLL lifecycle markers")
    opts=[i for i,line in enumerate(lines) if line.startswith('cmdline: "')
          and "kwin-life" in line[10:-1].split()]
    before=[i for i,line in enumerate(lines) if line=="KWIN-DLL: summary pass=2 fail=0"]
    after=[i for i,line in enumerate(lines) if line.startswith("desktop: started at ")]
    if not (len(opts)==len(before)==len(after)==1 and result and
            opts[0]<before[0]<result[0][0]<result[-1][0]<after[0]):
        errors.append("expected one opted-in startup, DLL proof, lifecycle, then desktop")
    if any("PANIC:" in line or "CPU exception " in line for line in lines):
        errors.append("fatal guest failure")
    return {"ok":not errors,"scope":"DLL lifecycle serial transcript only, not proof of boot",
            "serial_sha256":hashlib.sha256(raw).hexdigest(),
            "lifecycle":[line for i,line in result],"errors":errors}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("serial",type=Path)
    opt=parser.parse_args()
    result=inspect(opt.serial.read_bytes())
    print(json.dumps(result,indent=2))
    return 0 if result["ok"] else 1


if __name__=="__main__":
    sys.exit(main())
