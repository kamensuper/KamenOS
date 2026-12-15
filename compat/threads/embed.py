"""Embed only the fixed Relay PE and reviewed source. No guest filesystem input."""
import hashlib
from pathlib import Path
import sys

def main(folder):
    src = Path(__file__).resolve().parent
    records = [s.split("  ",1) for s in (src / "SHA256SUMS").read_text().splitlines()]
    if [r[1] for r in records] != ["relay.c", "Relay.exe"]:
        raise SystemExit("unexpected Relay manifest")
    for sha, name in records:
        raw = (src / name).read_bytes()
        if hashlib.sha256(raw).hexdigest() != sha:
            raise SystemExit("Relay fixture does not match manifest: " + name)
    if not (512 <= len(raw) <= 64 * 1024 and raw[:2] == b"MZ"):
        raise SystemExit("unexpected Relay payload")
    folder.mkdir(parents=True,exist_ok=True)
    (folder/"Relay.exe").write_bytes(raw)
    tmp = folder/"fixture.tmp"
    tmp.write_text("static const u8 relay_pe[] = {"+",".join(map(str,raw))+"};\n")
    tmp.replace(folder/"fixture.h")

if __name__ == "__main__":
    main(Path(sys.argv[1]))
