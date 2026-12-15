#!/usr/bin/env python3
"""Offline BIOS + UEFI evidence for the optional scheduled CRT worker proof.
Keep the raw third-party DLL traces private. Only the aggregate JSON is for release.
"""
import argparse
import json
from pathlib import Path
import re
from check_worker import check, records, sha, PROCESS, WORKER, ENTRIES, ORDER

BEGIN, RESUME, END = 0x60001ef0, 0x60001f68, 0x60001ef8
START, BACK, CALLBACK, FREE = 0x4e230000, 0x4e230010, 0x6000c200, 0x600025a8
DESTRUCTORS = (0x182005850, 0x1830035e0)
FIRST, LAST = 0x6effffa8, 0x6fffffa8
MARKER = 0x40027124
CONTEXT, RETURN = 0x60002168, 0x6000216f


def samples(text):
    # A timer can repeat a TB before its first instruction executes. Collapse
    # only a consecutive RF-resumed image of the same architectural state.
    prev = None
    for chunk in re.split(r'(?m)^RAX=', text)[1:]:
        block = 'RAX=' + chunk.split('----------------')[0].strip()
        match = re.search(r' RFL=([0-9a-f]{8}) ', block)
        check(match and 'EFER=' in block, 'incomplete architectural state')
        fl = int(match[1], 16)
        raw = block[:match.start(1)] + '%08x'%(fl & ~0x10000) + block[match.end(1):]
        if prev == raw and fl & 0x10000:
            continue
        prev = raw
        yield next(records(block))


def verify(cpu, serial, entropy):
    history, owner, values, steps, driver = [], set(), [], [], []
    queried = 0
    for row in samples(cpu):
        ip, gs, sp = row['RIP'], row['GS'], row['RSP']
        check(not (0x140000000 <= ip < 0x14010a000 or 0x180000000 <= ip < 0x1800b9000 or
                   0x181000000 <= ip < 0x18109d000), 'unexpected other PE execution')
        library = 0x182000000 <= ip < 0x18202c000 or 0x183000000 <= ip < 0x18300c000
        if not library and ip not in (0x6000c100, BEGIN, CONTEXT, RETURN, RESUME, END, START, BACK, CALLBACK, FREE):
            continue
        check(entropy and row['CPL'] == 3 and gs in (PROCESS, WORKER), 'CPL/TEB/entropy')
        owner.add(row['CR3'])
        if ip in ENTRIES:
            module, base = ENTRIES[ip]
            reason = row['RDX']
            secondary = reason in (2, 3)
            check(row['RCX'] == base and not row['R8'], 'DllMain arguments')
            check(gs == (WORKER if secondary else PROCESS), 'DllMain TEB')
            check(sp == (FIRST if secondary else LAST), 'DllMain stack')
            history.append((module, reason))
            if secondary:
                steps.append((module, reason))
        if ip in (0x6000c100, BEGIN, CONTEXT, RETURN, RESUME):
            esp = LAST+48 if ip == 0x6000c100 else LAST-48
            if ip in (CONTEXT, RETURN):
                esp -= 1280
                check(row['RDX'] == esp+40 and row['RCX'], 'context storage/handle')
                if ip == CONTEXT:
                    queried = row['RCX']
                else:
                    check(row['RCX'] == queried and row['RAX'] == 1, 'context reply')
            check(gs == PROCESS and sp == esp, 'driver frame')
            if ip == BEGIN:
                check(not row['RCX'] and not row['RDX'] and row['R8'] == CALLBACK, 'CRT arguments')
            if ip == RESUME:
                check(queried and row['RCX'] == queried and row['RCX'] != 0xffffffffffffffff, 'invalid thread handle')
            driver.append(ip)
        elif ip == START:
            check(gs == WORKER and sp == FIRST+48 and not row['RCX'] and not row['RAX'], 'initial gate')
            check(driver == [0x6000c100, BEGIN, CONTEXT, RETURN, RESUME], 'worker ran before resume')
            steps.append('start')
        elif ip == BACK:
            check(gs == WORKER and sp == FIRST+8, 'return frame')
            steps.append(('return', row['RAX']))
        elif ip == CALLBACK:
            check(gs == WORKER and sp == FIRST and row['RCX'] == 0x7124, 'worker argument')
            steps.append('callback')
        elif ip == END:
            check(gs == WORKER and sp == FIRST-48 and row['RCX'] == MARKER, 'thread status')
            steps.append('end')
        elif ip in DESTRUCTORS and gs == WORKER:
            check(sp == FIRST and row['RCX'] and row['RCX'] not in values, 'FLS data')
            values.append(row['RCX'])
            steps.append(('FLS', DESTRUCTORS.index(ip)))
        elif ip == FREE and gs == WORKER and sp == FIRST:
            check(values and row['RCX'] == values[-1], 'mismatched FLS free')
            steps.append('free')
    check('KWIN-DUO: STOP stage=runtime-pair ' in serial and 'browser=0 published=0 reclaimed=1' in serial,
          'missing safe stop')
    if not entropy:
        check(not owner and not history and not driver and 'KWIN-SPAWN:' not in serial and
              'reason=cfg-cookie complete=0' in serial, 'missing fail-closed cookie gate')
        return dict(entry_count=0, worker=False, closed=True, browser=False)
    check(history == ORDER and len(owner) == 1 and 0 not in owner, 'entry order/owner mismatch')
    check(driver == [0x6000c100, BEGIN, CONTEXT, RETURN, RESUME], 'missing or repeated primary')
    check(steps == ['start', (3,2), ('return',1), (4,2), ('return',1), 'callback', 'end',
                    ('FLS',0), 'free', ('return',0), ('FLS',1), 'free', ('return',0),
                    (4,3), ('return',1), (3,3), ('return',1)], 'worker transitions')
    final = re.findall(r'KWIN-SPAWN: status=0 cs=23 vector=80 rip=6000c1a2 result=40027124 '
                       r'calls=(\d+) events=4 switches=(\d+) waits=(\d+) wakes=(\d+) handles=0 success=1', serial)
    check(len(final) == 1 and 'KWIN-SPAWN: refused' not in serial and
          'reason=returned complete=1' in serial, 'worker result')
    calls, switches, waits, wakes = map(int, final[0])
    check(calls == 36 and switches >= 2 and switches % 2 == 0 and waits == wakes <= 1,
          'invalid worker lifecycle statistics')
    return dict(entry_count=len(history), worker=True, suspended_context=True, switches=switches, waits=waits, wakes=wakes,
                notifications=history[2:6], fls_freed=len(values), exit_code=MARKER, browser=False)


def replay(path, iso):
    env = json.loads((path/'boot.json').read_text())
    check(env['passed'] and env['checked_protocol'] and env['protections'] and env['keyboard_verified']
          and not env['network'] and not env['guest_disks'] and env['qemu_exit'] == 0, 'boot contract')
    check(env['iso_sha256'] == sha(iso) and env['serial_sha256'] == sha(path/'serial.log'), 'stale boot')
    check(env['cpu'] in ('max,la57=off,+nx,+rdrand','max,la57=off,+nx,-rdrand'), 'CPU contract')
    check(env['firmware'] in ('bios','uefi'), 'firmware contract')
    evidence = verify((path/'entry.log').read_text(), (path/'serial.log').read_text(), '+rdrand' in env['cpu'])
    return dict(evidence, firmware=env['firmware'], cpu=env['cpu'], trace_sha256=sha(path/'entry.log'))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('iso', type=Path)
    parser.add_argument('runs', type=Path, nargs='+')
    options = parser.parse_args()
    evidence = [replay(p, options.iso) for p in options.runs]
    print(json.dumps(evidence, indent=2))


if __name__ == '__main__':
    main()
