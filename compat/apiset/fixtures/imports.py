#!/usr/bin/env python3
"""Build ordinary MinGW import libraries from the reviewed local allowlist."""
from collections import defaultdict
from pathlib import Path
import os
import re
import subprocess
import sys
ROOT=Path(__file__).resolve().parent

def main(folder):
    folder.mkdir(parents=True,exist_ok=True)
    symbols=defaultdict(list)
    for line in (ROOT.parent/"contracts.inc").read_text().splitlines():
        if line.startswith("/*"): continue
        match=re.fullmatch(r'ROUTE\("(api-ms-win-core-[a-z]+-l[0-9-]+\.dll)", ([A-Za-z0-9]+)\)',line)
        if not match: raise ValueError(line)
        dll,name=match.groups()
        symbols[dll].append(name)
    if len(symbols)!=9 or sum(map(len,symbols.values()))!=37:
        raise ValueError("unexpected API inventory")
    def write(name,dll,entries):
        path=folder/(name+".def")
        path.write_text("LIBRARY "+dll+"\nEXPORTS\n"+"\n".join(entries)+"\n")
        subprocess.run([os.environ.get("MINGW_DLLTOOL","x86_64-w64-mingw32-dlltool"),
                         "-d",path.name,"-l",name+".a"],cwd=folder,check=True)
    for i,(dll,names) in enumerate(sorted(symbols.items())):
        write("contract"+str(i),dll,names)
    write("wrong-version","api-ms-win-core-sysinfo-l1-1-99.dll",["GetTickCount"])
    write("wrong-symbol","api-ms-win-core-sysinfo-l1-1-0.dll",["SetLastError"])

if __name__=="__main__":
    main(Path(sys.argv[1]))
