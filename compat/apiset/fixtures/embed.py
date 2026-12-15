#!/usr/bin/env python3
"""Embed exactly the reviewed, deterministic API-set fixtures into a build header."""
import hashlib
from pathlib import Path
import sys

FILES={"Contracts.exe":"api_client","wrong-version.exe":"api_badversion",
       "wrong-symbol.exe":"api_badsymbol","data.dll":"api_data"}

def main(out):
    root=Path(__file__).resolve().parent
    records=[s.split("  ",1) for s in (root/"SHA256SUMS").read_text().splitlines()]
    if [pair[1] for pair in records]!=list(FILES):
        raise SystemExit("fixture list mismatch")
    lines=["/* Fixed API-set test images: never read arbitrary guest paths. */", "#pragma once"]
    for digest,filename in records:
        raw=(root/filename).read_bytes()
        if not (512<=len(raw)<=128*1024 and raw[:2]==b"MZ" and hashlib.sha256(raw).hexdigest()==digest):
            raise SystemExit("bad or unreviewed API-set fixture: "+filename)
        lines.append("static const u8 "+FILES[filename]+"[] = {")
        for i in range(0,len(raw),16):
            lines.append("    "+",".join(f"0x{v:02x}" for v in raw[i:i+16])+",")
        lines.append("};")
    out.parent.mkdir(parents=True,exist_ok=True)
    temp=out.with_suffix(".tmp")
    temp.write_text("\n".join(lines)+"\n")
    temp.replace(out)

if __name__=="__main__":
    main(Path(sys.argv[1]))
