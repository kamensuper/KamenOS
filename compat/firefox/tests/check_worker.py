#!/usr/bin/env python3
"""Replay the private paired runtime worker with independent QEMU CPU records.

Inputs are disposable boot_guest.py output directories with trace_worker.sh.
Do not publish entry.log: it contains machine-code traces for third-party DLLs.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re

PROCESS = 0x50000000
WORKER = 0x4a000000
ENTRIES = {0x18201ba60: (3, 0x182000000), 0x1830044a0: (4, 0x183000000)}
ORDER = [(3, 1), (4, 1), (3, 2), (4, 2), (4, 3), (3, 3), (4, 0), (3, 0)]


def check(ok, message):
    if not ok:
        raise ValueError(message)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def records(text):
    chunks = re.split(r'(?m)^RAX=', text)[1:]
    previous=None
    for chunk in chunks:
        # QEMU logs a TB before executing it. An IRQ at that exact guest
        # boundary can resume at the same DllMain entry with RF set.
        # Coalesce only two consecutive samples with the same complete
        # architectural state, apart from the RF 0->1 transition. A
        # repeated non-RF sample and all changed-state samples stay visible.
        state=('RAX='+chunk).partition('CCS=')[0]
        flags=re.search(r'\bRFL=([0-9a-fA-F]+) ',state)
        if previous is not None and flags and int(flags[1],16)&0x10000:
            clean=state[:flags.start(1)]+format(int(flags[1],16)^0x10000,
                                               '0'+str(len(flags[1]))+'x')+state[flags.end(1):]
            if clean==previous and re.search(r'\bRIP=00000001(?:8201ba60|830044a0) ',state):
                previous=state
                continue
        previous=state
        row = dict((k, int(v, 16)) for k, v in
                   re.findall(r'\b(RAX|RIP|RCX|RDX|R8|RSP|CR3|CPL)\s*=([\da-fA-F]+)', 'RAX=' + chunk))
        gs = re.search(r'(?m)^GS =\w+ ([0-9a-fA-F]{16}) ', chunk)
        if gs:
            row['GS'] = int(gs[1], 16)
        check('RIP' in row and 'CPL' in row and gs, 'incomplete CPU record')
        yield row


def verify(cpu, serial, entropy):
    history, owner = [], set()
    driver = []
    for row in records(cpu):
        ip = row['RIP']
        check(not (0x140000000 <= ip < 0x14010a000 or 0x180000000 <= ip < 0x1800b9000 or
                   0x181000000 <= ip < 0x18109d000), 'unexpected other PE execution')
        if ip in (0x6000c100, 0x6000c200):
            check(row['CPL'] == 3, 'driver privilege')
            check(row['GS'] == (WORKER if ip == 0x6000c200 else PROCESS), 'driver TEB')
            driver.append(ip)
            owner.add(row['CR3'])
        if not (0x182000000 <= ip < 0x18202c000 or 0x183000000 <= ip < 0x18300c000):
            continue
        check(entropy and row['CPL'] == 3, 'unsigned admission or wrong CPL')
        owner.add(row['CR3'])
        check(row['GS'] in (PROCESS, WORKER), 'foreign TEB')
        if ip not in ENTRIES:
            continue
        module, base = ENTRIES[ip]
        reason = row['RDX']
        secondary = reason in (2, 3)
        check(row['RCX'] == base and not row['R8'], 'DllMain arguments')
        check(row['GS'] == (WORKER if secondary else PROCESS), 'DllMain TEB')
        check(row['RSP'] == (0x6effffa8 if secondary else 0x6fffffa8), 'DllMain stack')
        history.append((module, reason))
    check('KWIN-DUO: STOP stage=runtime-pair ' in serial and 'browser=0 published=0 reclaimed=1' in serial,
          'missing safe stop')
    if not entropy:
        check(not owner and not history and not driver and 'KWIN-WORKER:' not in serial and
              'reason=cfg-cookie complete=0' in serial, 'missing fail-closed cookie gate')
        return dict(entry_count=0, worker=False, closed=True, browser=False)
    check(history == ORDER and len(owner) == 1 and 0 not in owner, 'entry order/owner mismatch')
    check(driver == [0x6000c100, 0x6000c200], 'missing or repeated driver entry')
    events = re.findall(r'KWIN-WORKER: notify=(\d+) module=(\d+) reason=(\d+) tid=2003 teb=4a000000 result=1\b', serial)
    check(events == [(str(j+1), str(m), str(r)) for j,(m,r) in enumerate(ORDER[2:6])],
          'missing worker return')
    final = re.findall(r'KWIN-WORKER: status=0 cs=23 vector=80 rip=6000c18e result=40027124 '
                       r'calls=(\d+) events=4 switches=(\d+) waits=(\d+) wakes=(\d+) handles=0 success=1', serial)
    check(len(final) == 1 and 'KWIN-WORKER: refused' not in serial and
          'reason=returned complete=1' in serial, 'worker result')
    calls, switches, waits, wakes = map(int, final[0])
    check(calls >= 11 and switches >= 2 and switches % 2 == 0 and waits == wakes <= 1,
          'invalid worker lifecycle statistics')
    return dict(entry_count=len(history), worker=True, switches=switches, waits=waits, wakes=wakes,
                notifications=history[2:6], browser=False)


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
