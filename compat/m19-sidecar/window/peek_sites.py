#!/usr/bin/env python3
"""Check selected PeekMessageW sites in one SHA-pinned Windows XUL (no PE execution).

Run: python3 -B compat/m19-sidecar/window/peek_sites.py "$CORE/xul.dll"
Requires GNU objdump. Output is bounded counts, not bytes, PCs or a trace.
The selected .pdata records below are a static sample, not a control-flow proof.
"""
import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "compat/gdi"))
from surface_imports import VerifiedImports, require

XUL = "f03eff796427769e02711488eae56fb7fd45a82f408ac84ef013ff79f9f19a17"
# Zero-based x64 runtime-function records, only for this exact digest.
WRAPPER = 28801
DIRECT = (3135, 19601, WRAPPER, 36315, 36320, 68572)
POINTER = (3133, 5700, 120262)
CALLERS = (163011, 163025, 163098, 163102, 163103, 163121)


def slot_address(pe, base):
    names = [name for dll, name in pe.entries(True) if dll == "user32.dll"]
    require(len(names) == len(set(names)) == 209 and "PeekMessageW" in names,
            "Unexpected USER32 delay name table")
    table, length = pe.descriptor(13)
    rows = (pe.n("8I", pe.at(table + off, 32)) for off in range(0, length-31, 32))
    desc = [r for r in rows if r[1] and pe.name(r[1]).lower() == "user32.dll"]
    require(len(desc) == 1 and desc[0][0] == 1, "Expected one RVA-based USER32 descriptor")
    slot = desc[0][3] + names.index("PeekMessageW") * 8
    pe.at(slot, 8)
    return base + slot


def record(pe, index):
    table, size = pe.descriptor(3)
    require(12 * (index + 1) <= size, "Missing x64 runtime-function record")
    lo, hi, _ = pe.n("III", pe.at(table + 12 * index, 12))
    require(0 < hi - lo < 32768 and any(
        start <= lo < hi <= start + min(virtual, raw)
        and flags & 0x20000000 and not flags & 0x80000000
        for start, virtual, raw, _, flags in pe.sections), "Unexpected code range")
    return lo, hi


def decode(path, pe, base, index):
    lo, hi = record(pe, index)
    result = subprocess.run(["objdump", "-d", "-Mintel", "--no-show-raw-insn",
                             "--start-address=" + str(base + lo), "--stop-address=" + str(base + hi),
                             str(path.resolve(strict=True))], env=dict(os.environ, LC_ALL="C"),
                            capture_output=True, check=True, timeout=30, text=True)
    ops = []
    for line in result.stdout.splitlines():
        m = re.fullmatch(r"\s*([0-9a-f]+):\s+(\S+)\s*(.*)", line)
        if m:
            ops.append((int(m[1], 16), m[2], re.sub(r"\s+", "", m[3])))
    require(ops and ops[0][0] == base + lo and all(op != "(bad)" for _, op, _ in ops),
            "Incompatible GNU objdump output")
    return ops


def fifth(ops, call):
    # Win64: the caller puts the fifth DWORD beyond its 32-byte home area.
    # Require a nearby store followed only by register setup, never a call,
    # stack adjustment, memory write or branch in this straight-line slice.
    for i in range(call - 1, max(-1, call - 7), -1):
        _, op, arg = ops[i]
        m = re.fullmatch(r"DWORDPTR\[rsp\+0x20\],(0x[0-9a-f]+|ebp)", arg)
        if op == "mov" and m:
            return m[1]
        require(op in ("mov", "xor", "lea") and
                arg.split(",")[0] in ("rcx", "edx", "rdx", "r8d", "r9d", "edi", "ebx"),
                "Unrecognized fifth-argument setup")
    raise ValueError("Missing fifth-argument store")


def check(path):
    require(path.name == "xul.dll", "Use the verified private xul.dll")
    pe = VerifiedImports(path)
    require(hashlib.sha256(pe.data).hexdigest() == XUL, "Wrong XUL pin")
    base, = pe.n("Q", pe.opt + 24)
    slot = slot_address(pe, base)
    by_iat = re.compile(r"QWORDPTR\[rip[+-]0x[0-9a-f]+\]#0x" + format(slot, "x"))
    wrapper = hex(base + record(pe, WRAPPER)[0])
    direct, via_register, callers = Counter(), Counter(), Counter()
    forwarded = 0
    for index in DIRECT + POINTER + CALLERS:
        ops = decode(path, pe, base, index)
        for i, (pc, op, arg) in enumerate(ops):
            if index in DIRECT and op == "call" and by_iat.fullmatch(arg):
                value = fifth(ops, i)
                # One site also has a branch from a WM_TIMER range setup.
                # Check that its alternate store has the same remove flags.
                for j, (_, branch, operand) in enumerate(ops):
                    if branch.startswith("j") and operand == hex(pc):
                        require(fifth(ops, j) == value, "Different alternate call setup")
                if value == "ebp":
                    # Seven saved registers and 0x50 locals put the incoming
                    # fifth parameter at rsp + 7*8 + 0x50 + 0x28 = rsp + 0xb0.
                    require(index == WRAPPER and i == 68 and all(x[1] == "push" for x in ops[:7])
                            and ops[7][1:] == ("sub", "rsp,0x50")
                            and ops[12][1:] == ("mov", "ebp,DWORDPTR[rsp+0xb0]")
                            and ops[18][1:] == ("je", hex(ops[59][0]))
                            and not any(re.match(r"(r|e)?bp,|bp[lh],", x[2])
                                        for x in ops[13:19] + ops[59:i]),
                            "Unexpected wrapper fallback argument")
                    forwarded += 1
                else:
                    direct[int(value, 16)] += 1
            if index in POINTER and op == "mov":
                register, _, source = arg.partition(",")
                if register not in ("rbx", "r12", "r13", "r15") or not by_iat.fullmatch(source):
                    continue
                # Only the first call before any register reuse. These are
                # nonvolatile registers; no whole-function liveness claim.
                j = next((k for k in range(i + 1, len(ops))
                          if ops[k][1:] == ("call", register)), None)
                aliases = r"\b(rbx|ebx|bx|bh|bl)\b" if register == "rbx" else rf"\b{register}[dwb]?\b"
                require(j and j - i <= 32 and not any(re.search(aliases, x[2]) for x in ops[i+1:j]),
                        "Unconfirmed import-pointer use")
                via_register[int(fifth(ops, j), 16)] += 1
            if index in CALLERS and op == "call" and arg == wrapper:
                callers[int(fifth(ops, i), 16)] += 1
    require(hashlib.sha256(path.read_bytes()).hexdigest() == XUL, "Input changed during inspection")
    require(direct == {0: 2, 1: 9} and forwarded == 1 and via_register == {0: 2, 1: 2}
            and callers == {0: 3, 2: 10, 3: 3}, "Unexpected call-site sample")
    return {
        "scope": "Selected static Win64 call sites only; no runtime reachability or completeness claim.",
        "xul_sha256": XUL, "import": "user32.dll!PeekMessageW",
        "flags": {"0": "NOREMOVE", "1": "REMOVE", "2": "NOREMOVE|NOYIELD", "3": "REMOVE|NOYIELD"},
        "direct_iat_literals": direct, "direct_iat_forwarded": forwarded,
        "nonvolatile_import_pointer_literals": via_register,
        "direct_callers_of_forwarding_wrapper_literals": callers,
        "high_queue_mask_literals": sum(n for group in (direct, via_register, callers)
                                        for flags, n in group.items() if flags >> 16),
        "interpretation": "No PM_QS literal in this sample. Keep the queue fix optional, not a demonstrated Gecko blocker.",
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("xul", type=Path)
    print(json.dumps(check(parser.parse_args().xul), indent=2, sort_keys=True))
