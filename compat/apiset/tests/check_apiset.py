#!/usr/bin/env python3
"""Check exact API-set serial records; this is not boot authentication."""
from pathlib import Path
import argparse
import hashlib
import json
import re
import sys

EXPECTED=(
    "KWIN-APISET: begin",
    "KWIN-APISET: contracts pass cpl=3 exit=42 contracts=9 functions=37 loads=3 denied=2 reclaimed=1",
    "KWIN-APISET: version pass rejected-before-entry=1 reclaimed=1",
    "KWIN-APISET: symbol pass rejected-before-entry=1 reclaimed=1",
    "KWIN-APISET: data pass rejected-before-entry=1 reclaimed=1",
    "KWIN-APISET: repeat pass cpl=3 exit=42 contracts=9 functions=37 loads=3 denied=2 reclaimed=1",
    "KWIN-APISET: summary pass=5 fail=0",
)
STAMP=re.compile(r"^\[ *\d+\.\d{3}\] ")

def inspect(raw):
    lines=[STAMP.sub("",line) for line in raw.decode("utf-8","replace").splitlines()]
    result=[(i,line) for i,line in enumerate(lines) if "KWIN-APISET:" in line]
    errors=[]
    if tuple(line for i,line in result)!=EXPECTED:
        errors.append("missing, reordered, extra or failing API-set markers")
    opts=[i for i,line in enumerate(lines) if line.startswith('cmdline: "')
          and "kwin-apiset" in line[10:-1].split()]
    before=[i for i,line in enumerate(lines) if line=="KWIN-THREAD: summary pass=5 fail=0"]
    after=[i for i,line in enumerate(lines) if line.startswith("desktop: started at ")]
    if not (len(opts)==len(before)==len(after)==1 and result and
            opts[0]<before[0]<result[0][0]<result[-1][0]<after[0]):
        errors.append("expected one opted-in startup, Relay proof, API-set proof, then desktop")
    if any("PANIC:" in line or "CPU exception " in line for line in lines):
        errors.append("fatal guest failure")
    return {"ok":not errors,"scope":"API-set serial transcript only, not proof of boot",
            "serial_sha256":hashlib.sha256(raw).hexdigest(),
            "apiset":[line for i,line in result],"errors":errors}

def controls(raw):
    variants=[raw.replace(line.encode(),b"",1) for line in EXPECTED]
    variants.extend([
        raw.replace(b"kwin-apiset",b"kwin-invalid",1),
        raw.replace(b"functions=37",b"functions=36",1),
        raw.replace(b"rejected-before-entry=1",b"rejected-before-entry=0",1),
        raw.replace(EXPECTED[2].encode(),EXPECTED[3].encode(),1),
        raw+b"\nKWIN-APISET: begin\n",raw+b"\nPANIC: control\n"])
    for i,mutant in enumerate(variants):
        if inspect(mutant)["ok"]:
            raise ValueError(f"false acceptance of mutated transcript {i}")
    return len(variants)

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("serial",type=Path)
    parser.add_argument("--selftest",action="store_true")
    opt=parser.parse_args()
    raw=opt.serial.read_bytes()
    result=inspect(raw)
    if opt.selftest and result["ok"]: result["rejected_controls"]=controls(raw)
    print(json.dumps(result,indent=2))
    return 0 if result["ok"] else 1

if __name__=="__main__":
    sys.exit(main())
