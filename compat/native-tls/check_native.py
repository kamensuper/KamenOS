#!/usr/bin/env python3
"""Verify ordered native TLS state and the original Relay protocol together."""
import hashlib
import json
from pathlib import Path
import re
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"threads"))
from check import check, require

EXPECTED = (("first",33,50), ("bad-handles",17,0), ("guard",17,34),
            ("watchdog",17,34), ("repeat",33,50))

def verify(text):
    lines = [line for line in text.splitlines() if "KWIN-NATIVE" in line]
    relay = [line.replace("KWIN-NATIVE:", "KWIN-THREAD:").replace(
        "KWIN-NATIVE-STATS:", "KWIN-THREAD-STATS:") for line in lines]
    result = check(relay)
    rows = [re.sub(r"^\[\s*\d+\.\d+\] ", "", line) for line in lines
            if "KWIN-NATIVE" in line]
    require(len(rows) == 16, "missing or extra native TLS marker")
    for n, (case, primary, worker) in enumerate(EXPECTED):
        expected = f"KWIN-NATIVE-TLS: {case} pass main={primary} worker={worker}"
        require(rows[3*n] == expected, f"invalid {case} static-TLS state")
        require(rows[3*n+1].startswith(f"KWIN-NATIVE: {case} pass "), f"wrong {case} order")
        result[case].update(primary_tls=primary, worker_tls=worker)
    return result

def main():
    if len(sys.argv)!=2:
        sys.exit("usage: check_native.py path/to/serial.log")
    data=Path(sys.argv[1]).read_bytes()
    text=data.decode("utf-8",errors="replace")
    checked=verify(text)
    negative=[
        text.replace("main=33 worker=50", "main=33 worker=33",1),
        text.replace("main=17 worker=0", "main=17 worker=34",1),
        text.replace("KWIN-NATIVE-TLS: guard pass", "KWIN-NATIVE-TLS: guard FAIL",1),
        text.replace("KWIN-NATIVE-TLS: first", "KWIN-NATIVE-TLS: repeat",1),
        text.replace("KWIN-NATIVE-TLS: watchdog", "muted watchdog",1),
        text+"\nKWIN-NATIVE-TLS: repeat pass main=33 worker=50\n",
    ]
    for n,bad in enumerate(negative):
        try:
            verify(bad)
        except ValueError:
            continue
        raise ValueError(f"accepted negative control {n}")
    print(json.dumps({"serial_sha256":hashlib.sha256(data).hexdigest(),
                      "passed":True, "negative_controls":len(negative), "cases":checked},indent=2))
if __name__=="__main__":
    try: main()
    except (OSError,ValueError) as err: sys.exit("native TLS failed: "+str(err))
