#!/usr/bin/env python3
"""Check a file inside the guest's RAM disk without going through the guest: memfind.py <memory dump> <expected file content>
The dump comes from the QEMU monitor (pmemsave 0 <ram size> <file>). The RAM disk is located in it by looking for
blocks of build/rootfs.img that the session has not changed, then the expected content is looked for, block by block,
at block boundaries inside the disk only (so copies on the kernel heap do not count)."""
import mmap, sys
BS = 4096
img = open("build/rootfs.img", "rb").read()
f = open(sys.argv[1], "rb"); mem = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
exp = open(sys.argv[2], "rb").read()
def allfind(pat, lo=0, hi=None):
    out = []; p = mem.find(pat, lo, hi if hi is not None else len(mem))
    while p >= 0: out.append(p); p = mem.find(pat, p + 1, hi if hi is not None else len(mem))
    return out
probes = [i for i in range(64, len(img) // BS) if len(set(img[i * BS:(i + 1) * BS])) > 120]
probes = probes[::max(len(probes) // 6, 1)][:6]
bases = None
for i in probes:
    found = {p - i * BS for p in allfind(img[i * BS:(i + 1) * BS])}
    print(f"image block {i}: disk base candidates {[hex(b) for b in sorted(found)]}")
    bases = found if bases is None else bases & found
if not bases: sys.exit("the RAM disk was not found in the dump")
for base in sorted(bases):
    changed = sum(mem[base + i * BS:base + (i + 1) * BS] != img[i * BS:(i + 1) * BS] for i in range(len(img) // BS))
    print(f"disk at {hex(base)}: {changed} of {len(img) // BS} blocks differ from the image it was booted from")
    ok = True
    for n in range(0, len(exp), BS):
        chunk = exp[n:n + BS]
        hits = [p for p in allfind(chunk, base, base + len(img)) if (p - base) % BS == 0]
        print(f"  content bytes {n}..{n + len(chunk) - 1}: " + (f"in disk block {[(p - base) // BS for p in hits]}" if hits else "NOT FOUND at a block boundary"))
        ok = ok and bool(hits)
        if hits and len(chunk) < BS:                       # a short last block proves little by itself: show what follows the content
            for p in hits: print(f"    block {(p - base) // BS}: the 24 bytes after the content are {bytes(mem[p + len(chunk):p + len(chunk) + 24])!r}")
    print("  => expected content", "is on the disk" if ok else "is NOT all on the disk", f"({len(exp)} bytes)")
