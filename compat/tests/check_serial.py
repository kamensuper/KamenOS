#!/usr/bin/env python3
"""Check one KamenOS serial transcript, not the authenticity of its source.

For a real run capture stdout from a new, isolated QEMU boot, record the
image hash separately, and pass --require-desktop. Never call transcript
checks alone proof of boot, general PE support, or Windows Firefox.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

SUITE = (
    "KWIN: begin",
    "KWIN: marker pass cpl=3 exit=42 token=4b57494e",
    "KWIN: fault pass cpl=3 vector=6 rip=401000",
    "KWIN: console bytes=18 text=KWIN-WRITEFILE-OK",
    "KWIN: writefile pass cpl=3 exit=42",
    "KWIN: repeat pass cpl=3 exit=42 token=4b57494e",
    "KWIN: summary pass=4 fail=0",
)
PROTECTIONS = (
    "KWIN: protect nx pass cpl=3 vector=14 err=15 rip=6fffffd8 cr2=6fffffd8",
    "KWIN: protect readonly pass cpl=3 vector=14 err=7 rip=401000 cr2=401000",
    "KWIN: protections pass=2 fail=0",
)
TIMESTAMP = re.compile(r"^\[ *\d+\.\d{3}\] ")
# OVMF may leave clears and home-cursor codes on the first serial line.
# Strip *only* its observed escapes before a timestamped UEFI boot banner.
OVMF = re.compile(r"^(?:\x1b\[(?:2J|01;01H))+(?=\[ *\d+\.\d{3}\] KamenOS .+ starting, firmware: UEFI )")
START = re.compile(r"KamenOS .+ starting, firmware: .+")
DESKTOP = re.compile(r'desktop: started at [1-9]\d*x[1-9]\d*, theme ".+"')


def inspect(raw, *, normal=False, require_desktop=False, protect=False):
    """Fail closed on missing, reordered, repeated or unexpected markers."""
    lines = [TIMESTAMP.sub("", OVMF.sub("", line.removesuffix("\r"))) for line in
             raw.decode("utf-8", "replace").split("\n")]
    errors = []
    matches = [(n, line) for n, line in enumerate(lines) if "KWIN:" in line]
    expected = () if normal else SUITE
    if protect:
        expected += PROTECTIONS
        if normal:
            errors.append("normal boot cannot request protections")
    if tuple(line for _, line in matches) != expected:
        for index, (_, line) in enumerate(matches):
            if index >= len(expected) or line != expected[index]:
                errors.append(f"unexpected KWIN line #{index+1}: {line[:160]!r}")
                break
        if len(matches) != len(expected):
            errors.append(f"expected {len(expected)} KWIN lines, got {len(matches)}")
    if any("PANIC:" in line or "CPU exception " in line for line in lines):
        errors.append("kernel panic or CPU exception")
    boots = [n for n, line in enumerate(lines) if START.fullmatch(line)]
    desktops = [n for n, line in enumerate(lines) if DESKTOP.fullmatch(line)]
    if len(boots) > 1 or len(desktops) > 1:
        errors.append("multiple boots or desktop startups")
    if require_desktop or normal:
        if not boots or not desktops or boots[0] >= desktops[0]:
            errors.append("expected KamenOS startup followed by desktop")
        elif matches and (boots[0] > matches[0][0] or desktops[0] < matches[-1][0]):
            errors.append("diagnostic markers must lie between startup and desktop")
    return {"schema": 1, "scope": "serial transcript only", "ok": not errors,
            "mode": "normal" if normal else "diagnostic", "protect": protect,
            "serial_sha256": hashlib.sha256(raw).hexdigest(),
            "desktop": bool(desktops), "kwin": [line for _, line in matches],
            "firefox": "not tested", "errors": errors}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("serial", type=Path)
    parser.add_argument("--json", action="store_true", help="emit one JSON object")
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--protect", action="store_true",
                       help="also require the stack NX and text write-protection faults")
    modes.add_argument("--normal", action="store_true",
                        help="require normal boot to desktop without diagnostics")
    parser.add_argument("--require-desktop", action="store_true",
                        help="require exactly one boot and a desktop after recovery")
    args = parser.parse_args()
    try:
        report = inspect(args.serial.read_bytes(), normal=args.normal,
                         require_desktop=args.require_desktop, protect=args.protect)
    except OSError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(report, indent=2))
    elif report["ok"]:
        print(f'{report["mode"]} serial markers match; desktop={report["desktop"]}; '
              'Firefox not tested')
    else:
        print("; ".join(report["errors"]), file=sys.stderr)
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
