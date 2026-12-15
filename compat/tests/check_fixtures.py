#!/usr/bin/env python3
"""Rebuild two copies, check the reviewable PE ABI and the serial checker.

This is a deterministic HOST test. No PE file is executed and no synthetic
log is written to disk. Pass --dir to compare an existing kernel build.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile

import check_serial

GENERATOR = Path(__file__).resolve().parents[1] / "fixtures" / "generate.py"
# Pin the reviewed probes separately from the generator's own manifest.
REVIEWED = {
    "nx": "49deaea6da3e245ad4b9814f4acf0018c94a9a3b9efcdcd4f99795dfba2cdffd",
    "readonly": "8bbfec061d312463586a4d5341f544065f8ab012cc1e034b7f2923c1e45c6a3f",
    "marker": "18f9381174ad65e40c17577dfe178b47793429f56346a855d145cd94a1a846f9",
    "fault": "f79cf217b74d0dc5008c3ab36a55e5f3599824c45298eb9eb4aee893793a04bc",
    "writefile": "df96142b94b9ed60737251f442fb2d2d4edb6a4ab0c07f8a06d4660fdfd5d152",
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def verify_pe(data, name):
    def u(fmt, start):
        return struct.unpack_from("<" + fmt, data, start)
    with_imports = name == "writefile"
    count = 2 if with_imports else 1
    pe = u("I", 0x3c)[0]
    opt = pe + 24
    require(len(data) == 512 * (1+count) and data[:2] == b"MZ" and
            u("4sHHI", pe) == (b"PE\0\0", 0x8664, count, 0), f"{name}: COFF")
    require(u("H", pe+20) == (240,) and u("H", opt) == (0x20b,) and
            u("IIQII", opt+16) == (4096, 4096, 0x400000, 4096, 512),
            f"{name}: PE32+ layout")
    require(u("II", opt+56) == ((1+count)*4096, 512) and
            u("HH", opt+68) == (3, 0x100), f"{name}: subsystem and NX")
    for section in range(count):
        off = opt + 240 + 40*section
        tag, size, rva, raw_size, raw_at = u("8sIIII", off)
        flags = u("I", off+36)[0]
        require(tag.rstrip(b"\0") == (b".text", b".idata")[section] and
                0 < size <= 512 and rva == (section+1)*4096 and
                raw_size == 512 and raw_at == (section+1)*512 and
                flags == (0x60000020, 0x40000040)[section],
                f"{name}: invalid section {section}")
    require(u("I", opt+108)[0] == 16, f"{name}: directory count")
    for i in range(16):
        want = {1:(0x2000,40), 12:(0x2060,32)}.get(i, (0,0)) if with_imports else (0,0)
        require(u("II", opt+112+8*i) == want, f"{name}: data directory {i}")
    if with_imports:
        require(u("10I", 1024) == (0x2040, 0, 0, 0x2080, 0x2060, 0, 0, 0, 0, 0),
                "bad import descriptor")
        require(data[1152:1165] == b"KERNEL32.dll\0", "bad import DLL")
        lookups, iat = u("4Q", 1088), u("4Q", 1120)
        require(lookups == iat and lookups[3] == 0, "IAT/INT mismatch")
        for rva, symbol in zip(lookups, (b"GetStdHandle", b"WriteFile", b"ExitProcess")):
            require(data[1024+rva-8192:].startswith(b"\0\0" + symbol + b"\0"),
                    f"missing {symbol}")
        require(data[1280:1298] == b"KWIN-WRITEFILE-OK\n", "bad message")
        require(b"\xcd\x80" not in data[512:1024], "Win64 caller contains int80")
    require(hashlib.sha256(data).hexdigest() == REVIEWED[name], f"{name}: digest")


def verify_dir(path):
    header = (path/"kwin_fixtures.h").read_text() + (path/"kwin_protections.h").read_text()
    manifest = json.loads((path/"fixtures.json").read_text())
    for name in REVIEWED:
        data = (path / (name+".exe")).read_bytes()
        verify_pe(data, name)
        section = header.split(f"kwin_{name}_pe[] = {{", 1)[-1].split("};", 1)[0]
        linked = bytes(int(x, 16) for x in re.findall(r"0x([a-f0-9]{2}),", section))
        require(linked == data, f"compiled-in {name} differs from file")
        require(manifest.get(name+".exe") == {"size": len(data), "sha256": REVIEWED[name]},
                f"{name}: manifest")


def verify_checker():
    start = 'KamenOS test starting, firmware: BIOS'
    desktop = 'desktop: started at 1024x768, theme "test"'
    suite = list(check_serial.SUITE)
    def matches(lines, normal=False, protect=False):
        encoded = "".join("[   1.020] " + x + "\r\n" for x in lines).encode()
        return check_serial.inspect(encoded, normal=normal, require_desktop=True, protect=protect)["ok"]
    whole = [start, *suite, desktop]
    require(matches(whole), "valid transcript rejected")
    ansi = b"\x1b[2J\x1b[01;01H\x1b[01;01H" * 2
    uefi = b"[   0.012] KamenOS test starting, firmware: UEFI (64-bit)\r\n"
    require(check_serial.inspect(ansi + uefi + desktop.encode(), normal=True)["ok"],
            "valid OVMF banner rejected")
    require(not check_serial.inspect(ansi + "\n".join(suite).encode())["ok"],
            "ANSI prefix accepted on a diagnostic line")
    require(matches([start, desktop], True) and not matches(whole, True),
            "normal and diagnostic boot isolation")
    extra = list(check_serial.PROTECTIONS)
    protected = [start, *suite, *extra, desktop]
    require(matches(protected, protect=True) and not matches(protected) and
            not matches(whole, protect=True), "protection mode isolation")
    for n in range(len(protected)):
        require(not matches(protected[:n] + protected[n+1:], protect=True),
                "incomplete protection transcript accepted")
    for bad in (list(reversed(extra)), [x.replace("err=15", "err=7") for x in extra],
                [x.replace("cr2=401000", "cr2=401001") for x in extra]):
        require(not matches([start, *suite, *bad, desktop], protect=True),
                "incorrect fault evidence accepted")
    for n in range(len(whole)):
        require(not matches(whole[:n] + whole[n+1:]), "omitted line accepted")
        require(not matches(whole[:n] + whole[n:]*2), "duplicate accepted")
    for altered in ([start, *reversed(suite), desktop], [*whole, "PANIC: test"],
                    [start, desktop, *suite], [start, *(s.replace("cpl=3", "cpl=0")
                    for s in suite), desktop], [start, *suite, "KWIN: fail", desktop]):
        require(not matches(altered), "bad transcript accepted")


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--dir", type=Path, help="also check a built fixture directory")
    args = cli.parse_args()
    with tempfile.TemporaryDirectory() as root:
        dirs = [Path(root)/"a", Path(root)/"b"]
        for folder in dirs:
            subprocess.run([sys.executable, "-B", str(GENERATOR), "--out", str(folder)],
                           check=True)
            verify_dir(folder)
        if args.dir:
            verify_dir(args.dir)
            dirs.append(args.dir)
        for file in dirs[0].iterdir():
            for copy in dirs[1:]:
                require((copy / file.name).read_bytes() == file.read_bytes(),
                        f"nondeterministic output: {file.name}")
    verify_checker()
    print(f"HOST PASS: {len(REVIEWED)} deterministic PE32+ probes + transcript parser. "
          "No guest or Firefox executed.")


if __name__ == "__main__":
    main()
