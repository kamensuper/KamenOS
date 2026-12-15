"""Embed only the fixed Ferry PE and reviewed source. No guest filesystem input."""
import hashlib
from pathlib import Path
import sys

def main(folder):
    src = Path(__file__).resolve().parent
    records = [s.split("  ",1) for s in (src / "SHA256SUMS").read_text().splitlines()]
    if [r[1] for r in records] != ["ferry.c", "Ferry.exe"]:
        raise SystemExit("unexpected Ferry manifest")
    for sha, name in records:
        raw = (src / name).read_bytes()
        if hashlib.sha256(raw).hexdigest() != sha:
            raise SystemExit("Ferry fixture does not match manifest: " + name)
    if not (512 <= len(raw) <= 64 * 1024 and raw[:2] == b"MZ"):
        raise SystemExit("unexpected Ferry payload")
    folder.mkdir(parents=True,exist_ok=True)
    (folder/"Ferry.exe").write_bytes(raw)
    tmp = folder/"fixture.tmp"
    tmp.write_text("static const u8 ferry_pe[] = {"+",".join(map(str,raw))+"};\n")
    tmp.replace(folder/"fixture.h")

if __name__ == "__main__":
    main(Path(sys.argv[1]))
