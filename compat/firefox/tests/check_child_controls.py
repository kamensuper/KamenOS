#!/usr/bin/env python3
"""Exercise the sealed child replay verifier against in-memory evidence edits."""
import argparse
from pathlib import Path
import re
from check_child_boot import verify, check, MAIN, CHILD, CREATE, WAIT, RESUME, EXIT, PID, TID, STATUS, CLOSE


def controls(path):
    cpu = (path/'entry.log').read_text()
    serial = (path/'serial.log').read_text()
    check(verify(cpu, serial, True)['child'], 'no positive control')
    chunks = re.split(r'(?m)^RAX=', cpu)

    def idx(ip, last=False):
        rows = [i for i, block in enumerate(chunks) if f'RIP={ip:016x}' in block]
        return rows[-1 if last else 0]

    def modified(ip, name, value, last=False):
        rows = chunks.copy()
        i = idx(ip, last)
        row = 'RAX=' + rows[i]
        m = re.search(r'\b' + name + r'\s*=([\da-fA-F]+)', row)
        check(m and int(m[1], 16) != value, 'inapplicable change: ' + name)
        row = row[:m.start(1)] + f'{value:0{len(m[1])}x}' + row[m.end(1):]
        rows[i] = row[4:]
        return 'RAX='.join(rows)

    def duplicate(ip):
        i = idx(ip)
        return 'RAX='.join(chunks[:i] + [chunks[i]] + chunks[i:])

    root = int(re.search(r'CR3=([\da-f]+)', chunks[idx(MAIN)])[1], 16)
    cases = [(modified(*args), serial) for args in (
        (MAIN, 'RSP', 0x6fffffc8), (CHILD, 'CR3', root), (CHILD, 'CPL', 0),
        (CREATE, 'RCX', 0x6000c5d8), (CREATE+7, 'RAX', 0), (WAIT+7, 'RAX', 0),
        (RESUME, 'RCX', 0), (RESUME+7, 'RAX', 0), (PID+7, 'RAX', 1001, True),
        (TID+7, 'RAX', 2002, True), (EXIT, 'RCX', 0), (STATUS, 'RDX', 0),
        (CLOSE, 'RCX', 0, True), (0x1830044a0, 'RDX', 1, True))]
    cases.append((duplicate(CHILD), serial))
    for src, dst in [('handles=0 isolated=1', 'handles=1 isolated=1'),
                     ('isolated=1 success=1', 'isolated=0 success=1'),
                     ('browser=0 published=0 reclaimed=1', 'browser=1 published=0 reclaimed=1')]:
        check(src in serial, 'absent serial witness')
        cases.append((cpu, serial.replace(src, dst)))
    for i, (log, report) in enumerate(cases, 1):
        try:
            verify(log, report, True)
        except ValueError:
            continue
        raise ValueError(f'negative control {i} accepted')
    print(f'{path.name}: rejected {len(cases)} altered witnesses')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('positive', type=Path, nargs='+')
    for run in parser.parse_args().positive:
        controls(run)
