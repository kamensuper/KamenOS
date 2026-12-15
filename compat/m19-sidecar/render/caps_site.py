#!/usr/bin/env python3
"""Check one known static GetDeviceCaps(38) site in the SHA-pinned Windows XUL.

This is not a trace. No PE is executed, modified, embedded, or admitted. Only
the name, index and decoded flag masks are printed, never bytes or addresses.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'compat/gdi'))
from surface_imports import VerifiedImports, require

XUL = 'f03eff796427769e02711488eae56fb7fd45a82f408ac84ef013ff79f9f19a17'
RUNTIME_INDEX = 72929  # zero-based .pdata entry for this exact digest only


def check(path):
    require(path.name == 'xul.dll', 'use the verified private xul.dll')
    pe = VerifiedImports(path)
    require(hashlib.sha256(pe.data).hexdigest() == XUL, 'wrong XUL pin')
    base, = pe.n('Q', pe.opt + 24)
    exports = [n for dll, n in pe.entries(True) if dll == 'gdi32.dll']
    require(len(exports) == 76 and exports.count('GetDeviceCaps') == 1, 'unexpected GDI delay table')
    desc, size = pe.descriptor(13)
    # The existing reader enumerates names; check the unique corresponding
    # delay descriptor to turn the name index into the on-disk IAT slot.
    rows = [pe.n('8I', pe.at(desc + off, 32)) for off in range(0, size - 31, 32)]
    gdi = [r for r in rows if r[1] and pe.name(r[1]).lower() == 'gdi32.dll']
    require(len(gdi) == 1 and gdi[0][0] == 1, 'expected a single RVA-based GDI descriptor')
    slot = base + gdi[0][3] + 8 * exports.index('GetDeviceCaps')

    table, length = pe.descriptor(3)
    require(length >= 12 * (RUNTIME_INDEX + 1), 'no matching x64 function record')
    lo, hi, _ = pe.n('III', pe.at(table + 12 * RUNTIME_INDEX, 12))
    require(hi - lo == 153 and any(start <= lo < hi <= start + min(virtual, raw)
                                   and flags & 0x20000000 and not flags & 0x80000000
                                   for start, virtual, raw, _, flags in pe.sections), 'unexpected code range')
    result = subprocess.run(['objdump', '-d', '-Mintel', '--no-show-raw-insn',
                             '--start-address=' + str(base + lo), '--stop-address=' + str(base + hi),
                             str(path.resolve(strict=True))], env=dict(os.environ, LC_ALL='C'),
                            capture_output=True, check=True, timeout=30, text=True)
    require(hashlib.sha256(path.read_bytes()).hexdigest() == XUL, 'XUL changed during read')
    ops = [re.sub(r'\s+', '', m[1]) for m in re.finditer(r'^\s*[0-9a-f]+:\s+([^\n]+)$',
                                                        result.stdout, re.M)]
    calls = [i for i, op in enumerate(ops)
             if re.fullmatch(r'callQWORDPTR\[rip[+-]0x[0-9a-f]+\]#0x' + format(slot, 'x'), op)]
    calls = [i for i in calls if i and ops[i-1] == 'movedx,0x26']
    require(len(calls) == 1 and calls[0] < len(ops) - 20,
            'expected one direct RASTERCAPS call in this function; use GNU objdump')
    i = calls[0]
    # Win64: EAX return; EBX is the low half of nonvolatile RBX. Recover
    # bits selected by the local arithmetic, not any caller or page outcome.
    require(ops[i+1:i+4] == ['movebx,eax', 'lear15d,[rbx*4+0x0]', 'andr15d,0x4'],
            'missing bitmap-transfer bit test')
    require(ops[i+14].startswith('jne') and
            ops[i+15:i+21] == ['moveax,ebx', 'shreax,0x7', 'andeax,0x10',
                               'shrebx,0x8', 'andebx,0x20', 'orebx,eax'],
            'missing conditional stretch-bit tests')
    require(not any(re.match(r'\w+(?:rbx|ebx|bx|bh|bl)(?:,|$)', op) for op in ops[i+4:i+15]),
            'unexpected change to retained result')
    return {'scope': 'one static call site, not execution or startup reachability',
            'xul_sha256': XUL, 'import': 'gdi32.dll!GetDeviceCaps', 'index': 38,
            'selected': {'RC_BITBLT': 4 // 4},
            'conditionally_selected': {'RC_STRETCHBLT': 0x10 << 7, 'RC_STRETCHDIB': 0x20 << 8}}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('xul', type=Path)
    print(json.dumps(check(parser.parse_args().xul), sort_keys=True, indent=2))
