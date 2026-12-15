#!/usr/bin/env python3
"""Replay the private paired runtime + sealed child proof with CPU records.

Inputs are disposable boot_guest.py directories made with trace_child.sh.
Only the aggregate JSON may be shared; raw traces include third-party code.
"""
import argparse
import json
from pathlib import Path
import re
from check_worker import check, sha, PROCESS, ENTRIES
from check_spawn import samples

MAIN, CHILD, DETACH = 0x6000c400, 0x6000c800, 0x6000c060
STACK = 0x6fffffd8
CREATE, WAIT, RESUME, STATUS, CLOSE = 0x60002290, 0x60002228, 0x60001f68, 0x60001ec8, 0x60002320
PID, TID, EXIT = 0x60001800, 0x60001808, 0x600022a0
PARENT_CALLS = (CREATE, WAIT, RESUME, WAIT, STATUS, CLOSE, CLOSE)
PARENT_RETURNS = (1, 258, 1, 0, 1, 1, 1)
CHILD_CALLS = (PID, TID, EXIT)
CHILD_RETURNS = (1002, 2004)
MARKER = 0xc41234
ORDER = [(3, 1), (4, 1), (4, 0), (3, 0)]


def initial(row):
    check(row['RSP'] == STACK and not row['RCX'] and not row['RDX'] and not row['RAX'],
          'incorrect driver state')


def verify(cpu, serial, entropy):
    history, roots, lanes = [], [0, 0], []
    started = active = retired = False
    process = thread = 0
    events = [[], []]
    count = 0
    for row in samples(cpu):
        count += 1
        ip, root, gs, sp = row['RIP'], row['CR3'], row['GS'], row['RSP']
        check(not (0x140000000 <= ip < 0x14010a000 or 0x180000000 <= ip < 0x1800b9000 or
                   0x181000000 <= ip < 0x18109d000), 'unexpected other PE execution')
        library = 0x182000000 <= ip < 0x18202c000 or 0x183000000 <= ip < 0x18300c000
        driver = 0x6000c000 <= ip < 0x6000d000
        if not (active or library or driver):
            continue
        check(entropy and row['CPL'] == 3 and gs == PROCESS and root and not root & 4095,
              'invalid entropy/CPL/TEB/root')
        if not roots[0]:
            check(not active, 'missing primary')
            roots[0] = root
        if ip == DETACH:
            check(active and retired and root == roots[0], 'premature detach')
            active = False
        if library:
            check(root == roots[0] and not active, 'DLL entered in wrong process/phase')
            if ip in ENTRIES:
                module, base = ENTRIES[ip]
                check(row['RCX'] == base and not row['R8'] and sp == STACK-48, 'DLL arguments/stack')
                history.append((module, row['RDX']))
            continue
        if ip == MAIN:
            check(not started and not active and history == ORDER[:2] and root == roots[0],
                  'incorrect primary order')
            initial(row)
            started = active = True
        if ip == CHILD:
            check(active and not roots[1] and root != roots[0] and len(events[0]) >= 5,
                  'not resumed or not isolated')
            initial(row)
            roots[1] = root
        if not active:
            check(root == roots[0] and ip < MAIN, 'unexpected driver')
            continue
        check(root in roots, 'unrecognized address space')
        role = roots.index(root)
        check(not role or not retired, 'retired child resumed')
        if not lanes or lanes[-1] != role:
            lanes.append(role)
        if driver:
            if role:
                check(CHILD <= ip < 0x6000c860, 'child driver range')
            else:
                check(MAIN <= ip < 0x6000c5a0, 'parent driver range')
            continue
        check(0x60001000 <= ip < 0x60003000, 'outside closed service set')
        check(sp == STACK-(48 if role else 352), 'service stack')
        seq = events[role]
        idx, returned = divmod(len(seq), 2)
        calls = CHILD_CALLS if role else PARENT_CALLS
        returns = CHILD_RETURNS if role else PARENT_RETURNS
        check(idx < len(calls) and ip == calls[idx]+returned*7, 'missing or duplicated service')
        if returned:
            check(idx < len(returns) and row['RAX'] == returns[idx], 'invalid service return')
            if not role and idx == 3:
                check(retired, 'process signaled before child exit')
            check(row['RCX'] == seq[-1]['RCX'] and row['RDX'] == seq[-1]['RDX'],
                  'mismatched service argument pair')
        else:
            check(row['RAX'] == ip, 'service thunk register')
            rcx, rdx = row['RCX'], row['RDX']
            if role:
                if ip == EXIT:
                    check(rcx == MARKER, 'child exit code')
                    retired = True
            elif ip == CREATE:
                check(rcx == 0x6000c5da and rdx == 0x6fffff60 and not row['R8'], 'child arguments')
            elif ip == RESUME or idx == 1:
                check(0x5d000004 <= rcx <= 0x5dfffffc and not rcx & 3 and not rdx,
                      'invalid handle/initial poll')
                if idx == 1:
                    process = rcx
                else:
                    thread = rcx
                    check(process and process != thread, 'aliased handles')
            elif idx == 3:
                check(rcx == process and rdx == 1500, 'process wait')
            elif idx == 4:
                check(rcx == process and rdx == 0x6fffff58, 'process status')
            else:
                check(rcx == (thread if idx == 5 else process), 'close handle/order')
        seq.append(row)
    check(count and serial.count('KWIN-DUO: STOP stage=runtime-pair ') == 1 and
          'browser=0 published=0 reclaimed=1' in serial, 'missing safe stop')
    if not entropy:
        check(not history and not started and not any(roots) and 'KWIN-CHILD:' not in serial and
              'reason=cfg-cookie complete=0' in serial, 'missing fail-closed cookie gate')
        return dict(entry_count=0, child=False, closed=True, browser=False)
    check(history == ORDER and started and not active and retired and all(roots) and roots[0] != roots[1],
          'entry order/owner mismatch')
    check(list(map(len, events)) == [14, 5], 'incomplete lifecycle')
    final = re.findall(r'KWIN-CHILD: status=0 cs=23 vector=80 rip=6000c5a0 result=c41234 '
                       r'calls=11 stages=7,3 switches=(\d+) observed=(\d+) waits=(\d+) wakes=(\d+) '
                       r'handles=0 isolated=1 success=1\b', serial)
    check(len(final) == 1 and serial.count('KWIN-CHILD:') == 1 and 'reason=returned complete=1' in serial,
          'child result')
    switches, observed, waits, wakes = map(int, final[0])
    check(switches == observed and switches >= 2 and switches % 2 == 0 and
          len(lanes) >= 3 and len(lanes)-1 <= switches and lanes[0] == lanes[-1] == 0 and
          waits == wakes <= 1, 'lifecycle statistics')
    return dict(entry_count=len(history), child=True, distinct_cr3=True, child_pid=1002, child_tid=2004,
                exit_code=MARKER, parent_calls=7, child_calls=3, switches=switches, waits=waits, wakes=wakes,
                browser=False)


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
