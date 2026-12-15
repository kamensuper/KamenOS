#!/usr/bin/env python3
"""Check this source tree's restricted Firefox providers, never execute a PE.

Run from any directory:
  python3 -B compat/firefox/tests/check_providers.py /path/to/verified-inputs

The argument must contain the two Win64 binaries from the authenticated
Firefox 157.0 en-US release. This test pins them again and independently
reads only their ordinary imports. No Mozilla files or code are embedded.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
from struct import unpack_from
import subprocess
import tempfile

BASE = Path(__file__).resolve().parents[3]
PIN = {
    'firefox.exe': ('6a6175344a8cb4215d3c5202f718531adc0c13828e36f47a13a934cee61c0c7b', 324, 19),
    'mozglue.dll': ('b70e0997bd8e7ea3e5caf90c84e33c07272e1ee11dba21ab16b596111019b2c4', 235, 45),
}


def require(value, message):
    if not value:
        raise ValueError(message)


def normal(path):
    digest, expected, modules = PIN[path.name]
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_size <= 2 * 1024 * 1024,
            f'{path.name}: need a regular release file')
    with path.open('rb') as f:
        data = f.read(2 * 1024 * 1024 + 1)
    require(hashlib.sha256(data).hexdigest() == digest, f'{path.name}: SHA-256 mismatch')
    # File-backed RVA translation is needed only for these two pinned,
    # non-ordinal import tables. This is not a general PE loader.
    pe, = unpack_from('<I', data, 60)
    sig, machine, count = unpack_from('<4sHH', data, pe)
    size, = unpack_from('<H', data, pe + 20)
    opt = pe + 24
    require(sig == b'PE\0\0' and machine == 0x8664 and
            unpack_from('<H', data, opt) == (0x20b,), 'expected PE32+')
    sections = [unpack_from('<III', data, opt + size + 40 * i + 12) for i in range(count)]

    def offset(rva, length):
        for va, raw_size, file_offset in sections:
            if va <= rva and rva + length <= va + raw_size:
                at = file_offset + rva - va
                require(at + length <= len(data), 'past end of signed file')
                return at
        raise ValueError('RVA has no file data')

    def name(rva):
        start = offset(rva, 1)
        end = data.index(b'\0', start, start + 1024)
        offset(rva, end + 1 - start)
        return data[start:end].decode('ascii')

    table, length = unpack_from('<II', data, opt + 120)
    pairs = []
    for i in range(length // 20):
        row = unpack_from('<IIIII', data, offset(table + i * 20, 20))
        if not any(row):
            break
        dll = name(row[3]).lower()
        for j in range(expected + 1):
            hint, = unpack_from('<Q', data, offset((row[0] or row[4]) + j * 8, 8))
            if not hint:
                break
            require(hint < 2 ** 32, 'unexpected ordinal or oversized RVA')
            pairs.append((dll, name(hint + 2)))
        else:
            raise ValueError('unterminated name table')
    else:
        raise ValueError('unterminated module table')
    require(len(pairs) == len(set(pairs)) == expected and
            len({dll for dll, _ in pairs}) == modules, f'{path.name}: unexpected normal import set')
    return pairs


def write_rows(inputs, dest):
    standard = (BASE / 'compat/apiset/contracts.inc').read_text(encoding='ascii')
    api = set(re.findall(r'ROUTE\("([^"]+)",\s*(\w+)\)', standard))
    require(len(api) == 37, 're-audit ordinary API-set contracts')
    api.update({
        ('api-ms-win-core-string-l1-1-0.dll', 'WideCharToMultiByte'),
        ('api-ms-win-core-processenvironment-l1-1-0.dll', 'SetEnvironmentVariableW'),
    })
    kernel = {name for _, name in api} | {
        'GetProcessHeaps', 'HeapDestroy', 'FreeEnvironmentStringsW',
        'GetCurrentDirectoryW', 'GetEnvironmentStringsW', 'GetEnvironmentVariableW',
        'MultiByteToWideChar', 'ExpandEnvironmentStringsW',
    }
    require(len(kernel) == 47, 'expected 47 exact operations')
    with dest.open('w', encoding='ascii') as out:
        for i, image in enumerate(PIN):
            for dll, name in normal(inputs / image):
                allow = (dll, name) in api or (dll == 'kernel32.dll' and name in kernel)
                print('{%s,%s,%d,%d},' % (json.dumps(dll), json.dumps(name), allow, i), file=out)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('inputs', type=Path)
    parser.add_argument('--cc', default=os.environ.get('CC', 'cc'))
    parser.add_argument('--no-sanitize', action='store_true',
                        help='for hosts lacking the address/UB sanitizers')
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='kwin-ff-provider-') as name:
        work = Path(name)
        write_rows(args.inputs.resolve(), work / 'direct_rows.inc')
        flags = [args.cc, '-std=c11', '-I.', '-Ikernel', '-I' + name,
                 '-Wall', '-Wextra', '-Wpedantic', '-Werror', '-fno-common']
        subprocess.run(flags + ['-O2', '-ffreestanding', '-mno-red-zone', '-mno-sse',
                                 '-mno-sse2', '-mcmodel=kernel', '-fno-pie',
                                 '-fno-stack-protector', '-x', 'c', '-c', '-',
                                 '-o', str(work / 'provider.o')],
                       input=b'#include "compat/firefox/kwin_ff_services.h"\n',
                       cwd=BASE, check=True)
        sources = ['compat/firefox/tests/provider.c', 'compat/profile/kwin_profile.c',
                   'compat/apiset/kwin_apiset.c', 'compat/dll/kwin_link.c',
                   'compat/dll/kwin_dll.c', 'compat/dll/kwin_dll_vm.c',
                   'kernel/kwin_pe.c', 'kernel/kwin_vm.c', 'kernel/kwin_invoke.c',
                   'kernel/kwin_time.c', 'kernel/kwin_process.c', 'kernel/kwin_memory.c']
        flags += ['-O1', '-g', '-DKWIN_VM_HOST_TEST', '-fno-omit-frame-pointer',
                  '-fno-pie', '-no-pie']
        if not args.no_sanitize:
            flags += ['-fsanitize=address,undefined', '-fno-sanitize-recover=all']
        subprocess.run(flags + sources + ['-o', str(work / 'provider')], cwd=BASE, check=True)
        # ptrace-based test hosts cannot run LSan. The host allocation
        # counter independently checks zero live kernel allocations.
        env = dict(os.environ, ASAN_OPTIONS='detect_leaks=0:halt_on_error=1',
                   UBSAN_OPTIONS='halt_on_error=1')
        subprocess.run([str(work / 'provider')], cwd=work, env=env, check=True)


if __name__ == '__main__':
    main()
