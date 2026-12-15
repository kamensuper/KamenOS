#!/usr/bin/env python3
"""Static software-paint review, only for the pinned Firefox 157 x64 XUL.

Run from the root with: python3 -B compat/m19-sidecar/render/paint_sites.py "$FF_RELEASE/core/xul.dll"
GNU objdump (tested 2.44) decodes only the listed x64 runtime functions.
Counts are nearby argument setups, not executions, startup reachability, or
an exhaustive call graph. No binary, instruction listing or address is emitted.
"""
import argparse
from collections import Counter, defaultdict
import json
import os
from pathlib import Path
import re
import subprocess

from caps_site import XUL, VerifiedImports, require
from prepare import digest

# Reviewed zero-based .pdata indices; meaningless outside this exact hash.
FUNCTIONS = (5535, 7790, 25299, 43163, 47155, 72937, 72939, 72946, 72947,
             72956, 72957, 72962, 72964, 72978, 72979, 73001, 75285, 75293,
             81764, 86818, 144231, 144232, 144288, 144300, 144352, 144429,
             144528, 162622, 163472, 163707, 163898, 183200, 183201, 183203)
# API: (one-based Win64 argument, values relevant to the software path).
REVIEW = {
    'GetDC': (1, {0: 'NULL HWND'}),
    'CreateCompatibleDC': (1, {0: 'NULL HDC'}),
    'CreateDIBSection': (3, {0: 'DIB_RGB_COLORS (usage only, not compression)'}),
    'GetFontData': (2, {0: 'whole font', 0x70616d63: 'cmap'}),
    'GetGlyphOutlineW': (3, {0x80: 'glyph index + metrics', 0x82: 'glyph index + native outline'}),
    'SetStretchBltMode': (2, {4: 'HALFTONE'}),
    'BitBlt': (9, {0x00cc0020: 'SRCCOPY', 0x40cc0020: 'SRCCOPY | CAPTUREBLT'}),
    'StretchDIBits': (13, {0x00cc0020: 'SRCCOPY'}),
}


def slots(pe, base):
    desc, size = pe.descriptor(13)
    rows = [pe.n('8I', pe.at(desc + off, 32)) for off in range(0, size - 31, 32)]
    imports = defaultdict(list)
    for dll, name in pe.entries(True):
        imports[dll].append(name)
    result = {}
    for dll in ('user32.dll', 'gdi32.dll'):
        records = [r for r in rows if r[1] and pe.name(r[1]).lower() == dll]
        require(len(records) == 1 and records[0][0] == 1, 'expected one RVA delay table per DLL')
        for i, name in enumerate(imports[dll]):
            if name in REVIEW:
                require((name == 'GetDC') == (dll == 'user32.dll'), 'wrong provider')
                result[base + records[0][3] + 8*i] = name
    require(len(result) == len(REVIEW) and set(result.values()) == REVIEW.keys(), 'unexpected slots')
    return result


def setup(ops, index):
    # Only a short local hint. Stop on intervening control transfers, unknown
    # assignments, or stack adjustments. No assumptions about other paths.
    regs = {1: ('ecx', 'rcx', 'cx', 'cl', 'ch'), 2: ('edx', 'rdx', 'dx', 'dl', 'dh'),
            3: ('r8d', 'r8', 'r8w', 'r8b')}.get(index)
    for op, args in reversed(ops[-17:]):
        if op.startswith(('call', 'j', 'ret', 'loop')) or op in ('div', 'idiv', 'mul'):
            break
        dest, _, value = args.partition(',')
        if regs:
            if dest not in regs:
                continue
            if dest in regs[:2] and op in ('xor', 'sub') and dest == value:
                return 0
            if dest not in regs[:2]:
                break
        else:
            if dest in ('rsp', 'esp') or op in ('push', 'pop'):
                break
            # 32-byte register home area precedes argument five.
            if dest not in [f'{t} PTR [rsp+{8*(index-1):#x}]' for t in ('DWORD', 'QWORD')]:
                continue
        if op == 'mov' and re.fullmatch(r'0x[0-9a-f]+|[0-9]+', value):
            return int(value, 0)
        break
    return None


def audit(path):
    require(path.name == 'xul.dll', 'use verified xul.dll')
    pe = VerifiedImports(path)
    require(digest(path) == XUL, 'wrong XUL pin')
    base, = pe.n('Q', pe.opt + 24)
    table, length = pe.descriptor(3)
    targets = slots(pe, base)
    counts = defaultdict(Counter)
    for index in FUNCTIONS:
        require(length >= 12*(index+1), 'missing runtime-function record')
        lo, hi, _ = pe.n('III', pe.at(table + 12*index, 12))
        require(0 < hi-lo < 65536 and any(start <= lo < hi <= start + min(virtual, raw)
                and flags & 0x20000000 and not flags & 0x80000000
                for start, virtual, raw, _, flags in pe.sections), 'unexpected code range')
        text = subprocess.run(['objdump', '-d', '-Mintel', '--no-show-raw-insn',
                               '--start-address=' + str(base + lo), '--stop-address=' + str(base + hi),
                               str(path.resolve(strict=True))], env=dict(os.environ, LC_ALL='C'),
                              capture_output=True, check=True, timeout=30, text=True).stdout
        ops = []
        for line in text.splitlines():
            match = re.match(r'^\s*[0-9a-f]+:\s+(\S+)\s*(.*)', line)
            if not match:
                continue
            op, args = match.groups()
            addr = re.fullmatch(r'QWORD PTR \[rip[+-]0x[0-9a-f]+\]\s+#\s+0x([0-9a-f]+)', args.strip())
            if op == 'call' and addr:
                name = targets.get(int(addr[1], 16))
                if name:
                    arg, labels = REVIEW[name]
                    value = setup(ops, arg)
                    counts[name][labels.get(value, 'unknown/other')] += 1
            ops.append((op, args.partition('#')[0].strip()))
    require(digest(path) == XUL, 'XUL changed during read')
    require(set(counts) == REVIEW.keys() and sum(sum(c.values()) for c in counts.values()) == 55,
            'unexpected direct-call count; use GNU objdump 2.44')
    return {'scope': 'static local setups only, not execution or startup requirements',
            'xul_sha256': XUL, 'runtime_functions': len(FUNCTIONS), 'direct_sites': counts}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('xul', type=Path)
    print(json.dumps(audit(parser.parse_args().xul), sort_keys=True, indent=2))
