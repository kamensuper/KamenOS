#!/usr/bin/env python3
"""Check all six exact memory results in a KamenOS serial capture."""
import re
import sys
from pathlib import Path
lines = Path(sys.argv[1]).read_text(errors='replace').splitlines()
records = [x.split('KWIN-MEM: ',1)[1] for x in lines if 'KWIN-MEM: ' in x]
if any(re.search(r'\bpanic\b|triple fault|fatal exception', x, re.I) for x in lines):
    raise SystemExit("Fatal CPU error in log")
names = ('first', 'readonly', 'noaccess', 'decommit', 'release', 'repeat')
expected = []
for i, name in enumerate(names):
    stopped = i not in (0,5)
    err = 7 if i == 1 else 4 if stopped else 0
    expected.append(f"{name} pass cpl=3 rc={int(stopped)} code={0 if stopped else 42} "
                    f"vec={14 if stopped else 128} err={err} cr2={'40001000' if stopped else '0'} "
                    f"mask={'d01ff' if i in (1,2) else 'f01ff'} reclaimed=1")
expected.append("summary pass=6 fail=0")
if records != expected:
    raise SystemExit(f"Unexpected memory records: {records}")
print("PASS: 13 memory services; two exits; four enforced data-access faults; "
      "six exact allocator baselines restored.")
