#!/usr/bin/env python3
"""Check Static TLS callback markers, order, and recovery. No claims of boot authenticity."""
from pathlib import Path
import argparse
import hashlib
import json
import re
import sys

EXPECTED=(
    "KWIN-TLS: begin",
    "KWIN-TLS: template pass cpl=3 trace=ABDEXabde static=2 callbacks=6 dll=2 exe=1 dynamic-live=0",
    "KWIN-TLS: refusal pass cpl=3 trace=ABRabr static=2 callbacks=4 dll=2 exe=0 dynamic-live=0",
    "KWIN-TLS: repeat pass cpl=3 trace=ABDEXabde static=2 callbacks=6 dll=2 exe=1 dynamic-live=0",
    "KWIN-TLS: summary pass=3 fail=0",
)
STAMP=re.compile(r"^\[ *\d+\.\d{3}\] ")


def inspect(raw):
    lines=[STAMP.sub("",line) for line in raw.decode("utf-8","replace").splitlines()]
    result=[(i,line) for i,line in enumerate(lines) if "KWIN-TLS:" in line]
    errors=[]
    if tuple(line for i,line in result)!=EXPECTED:
        errors.append("missing, reordered, extra or failing static TLS markers")
    opts=[i for i,line in enumerate(lines) if line.startswith('cmdline: "')
          and "kwin-tls" in line[10:-1].split()]
    before=[i for i,line in enumerate(lines) if line=="KWIN-LIFE: summary pass=3 fail=0"]
    after=[i for i,line in enumerate(lines) if line.startswith("desktop: started at ")]
    if not (len(opts)==len(before)==len(after)==1 and result and
            opts[0]<before[0]<result[0][0]<result[-1][0]<after[0]):
        errors.append("expected one opted-in startup, lifecycle proof, static TLS, then desktop")
    if any("PANIC:" in line or "CPU exception " in line for line in lines):
        errors.append("fatal guest failure")
    return {"ok":not errors,"scope":"static TLS serial transcript only, not proof of boot",
            "serial_sha256":hashlib.sha256(raw).hexdigest(),
            "static_tls":[line for i,line in result],"errors":errors}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("serial",type=Path)
    opt=parser.parse_args()
    result=inspect(opt.serial.read_bytes())
    print(json.dumps(result,indent=2))
    return 0 if result["ok"] else 1


if __name__=="__main__":
    sys.exit(main())
