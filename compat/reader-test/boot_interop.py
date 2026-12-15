#!/usr/bin/env python3
"""Boot M8 interop through all six KamenOS menu choices on offline QEMU.

One run: boot_interop.py release.iso fresh-output --entry 1 [--uefi].
Entries 1 & 3 add API-set contracts, per-thread PE TLS and a parent/child
pipe exercise to the M7 runtime suite. The other four retain isolation.
"""
import mmap
import re
import sys

import boot_reader as app
from boot_reader import fs, gui, rt, process, runtime, viewer

IMAGES = {
    'Contracts.exe': (7168, '0c92c2ef91be72dd20eaf22afc9545d3b440891af2c1282e88c0b0f99a98b02d'),
    'wrong-version.exe': (3584, 'f1668ba783f5891273442bb39cb3d2966b80f5f19ab5008afd42094855618680'),
    'wrong-symbol.exe': (3584, '152de8875d6428a41988503242125563346045df9af095306be137d554f9224b'),
    'data.dll': (3072, '0d4c259adb9ba64cd9ade9babf90639eb7460cd3e1bde97c56e69d023f8c4161'),
    'NativeRelay.exe': (6656, 'aee38add3fd77812def92c61c3a255ad2cc778496e339ee6f8f9e0ebcfa9937f'),
    'Ferry.exe': (5632, '198f0337fd840c2d54d45c42b121fe17aeb251f2adc6ccf061a948d078bec847'),
}
APPS = {**app.APPS, **IMAGES}
NAMES = {**app.NAMES, 1: 'interop-reader', 3: 'interop-only'}
EXTRA = ' kwin-apiset kwin-native-tls kwin-pipes'
INTEROP = runtime.RUNTIME + EXTRA
TOKENS = {**app.TOKENS, 1: INTEROP + ' kwin-reader', 3: INTEROP}
TERMINALS = {**app.TERMINALS, 1: {'kwin-apiset', 'kwin-native', 'kwin-pipe', 'kwin-gui'},
             3: {'kwin-apiset', 'kwin-native', 'kwin-pipe'}}
APISET = [
    'KWIN-APISET: begin',
    'KWIN-APISET: contracts pass cpl=3 exit=42 contracts=9 functions=37 loads=3 denied=2 reclaimed=1',
    'KWIN-APISET: version pass rejected-before-entry=1 reclaimed=1',
    'KWIN-APISET: symbol pass rejected-before-entry=1 reclaimed=1',
    'KWIN-APISET: data pass rejected-before-entry=1 reclaimed=1',
    'KWIN-APISET: repeat pass cpl=3 exit=42 contracts=9 functions=37 loads=3 denied=2 reclaimed=1',
    'KWIN-APISET: summary pass=5 fail=0',
]
NATIVE_TLS = [(33, 50), (17, 0), (17, 34), (17, 34), (33, 50)]
PIPE_RESULT = re.compile(r'KWIN-PIPE: ([a-z-]+) pass cpl=3 rc=0 code=42 vec=128 rip=600000c9 '
                         r'calls=([1-9][0-9]{0,2}) reclaimed=1')
PIPE_SWITCH = re.compile(r'KWIN-PIPE-SWITCH: ([a-z-]+) switched=(\d+) observed=(\d+) '
                         r'parent=(\d+) child=(\d+) launch=1 inherit=2 retired=2 handles=0')
PIPE_IO = re.compile(r'KWIN-PIPE-IO: ([a-z-]+) sent=(\d+) read=(\d+) stalled=(\d+) '
                     r'broken=2 stale=2 denied=4 badptr=1 exit=([0-9a-f]+) vec=(\d+) '
                     r'err=([0-9a-f]+) cr2=([0-9a-f]+) rip=([0-9a-f]+)')


def inventory(iso):
    """Pin each new PE to the reviewed bytes inside the kernel, not arbitrary disc slack."""
    found = {}
    with iso.open('rb') as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as disc:
        off, size = fs.iso_file(disc, b'KAMENOS.ELF;1')
        end = off + size
        pos = disc.find(b'MZ', off, end)
        while pos >= 0 and len(found) < len(IMAGES):
            for name, (n, digest) in IMAGES.items():
                if name not in found and pos + n <= end and fs.sha(disc[pos:pos+n]) == digest:
                    found[name] = dict(bytes=n, sha256=digest, offset_in_iso=pos)
            pos = disc.find(b'MZ', pos+2, end)
    gui.require(set(found) == set(IMAGES), 'missing interop image: ' + str(set(IMAGES)-set(found)))
    return found


def native_rows(rows):
    gui.require(len(rows) == 16 and rows[-1] == 'KWIN-NATIVE: summary pass=5 fail=0',
                'missing native TLS checks')
    result_pattern = re.compile(rt.PTRN.pattern.replace('KWIN-THREAD:', 'KWIN-NATIVE:'))
    stats_pattern = re.compile(rt.STATS.pattern.replace('KWIN-THREAD-STATS:', 'KWIN-NATIVE-STATS:'))
    results = {}
    for i, name in enumerate(runtime.CASES):
        main, worker_tls = NATIVE_TLS[i]
        tag, result, stats = rows[i*3:i*3+3]
        gui.require(tag == f'KWIN-NATIVE-TLS: {name} pass main={main} worker={worker_tls}',
                    'wrong per-thread TLS data: ' + name)
        outcome, tally = result_pattern.fullmatch(result), stats_pattern.fullmatch(stats)
        gui.require(outcome and tally and outcome[1] == tally[1] == name, 'wrong native case: ' + name)
        rc, code, vec = map(int, outcome.group(2, 3, 4))
        err, addr, rip = (int(value, 16) for value in outcome.group(5, 6, 7))
        calls = int(outcome[8])
        sw, timer, waits, wakes, expired, signals, worker, live, stale, denied = map(int, tally.groups()[1:])
        gui.require(0 < calls <= 512 and timer <= sw < 2048, 'impossible native call counts')
        if name in ('guard', 'watchdog'):
            gui.require(code == 0 and sw >= 1 and
                        (wakes, expired, signals, worker, live, stale, denied) == (0, 1, 0, 259, 3, 0, 0),
                        'not a controlled TLS worker stop')
            # NativeRelay is rebased from 0x500000 to 0x400000 by the lab.
            if name == 'guard':
                gui.require((rc, vec, err, addr, rip) == (1, 14, 6, 0x6efeffff, 0x40114a),
                            'wrong TLS worker guard fault site')
            else:
                gui.require((rc, vec, err, addr) == (3, 32, 0, 0) and rip in (0x40115e, 0x401160),
                            'watchdog did not interrupt the reviewed TLS loop')
        else:
            gui.require((rc, code, vec, err, addr, rip, live) == (0, 42, 128, 0, 0, 0x600000c9, 0),
                        'unclean native TLS exit')
            if name == 'bad-handles':
                gui.require((sw, waits, wakes, expired, signals, worker, stale, denied, calls) ==
                            (0, 0, 0, 0, 0, 0, 3, 1, 24), 'wrong invalid-handle results')
            else:
                gui.require(timer >= 10 and waits == wakes + 1 and wakes > 0 and
                            (expired, signals, worker, stale, denied, calls) == (1, 33, 73, 0, 0, 125),
                            'native TLS event handoff missing')
        results[name] = dict(main_tls=main, worker_tls=worker_tls, calls=calls, switches=sw,
                             preemptions=timer, vector=vec, rip=outcome[7], reclaimed=True)
    return results


def pipe_rows(rows):
    gui.require(len(rows) == 10 and rows[-1] == 'KWIN-PIPE: summary pass=3 fail=0',
                'missing parent/child checks')
    results = {}
    for i, name in enumerate(('first', 'private-page', 'repeat')):
        outcome = PIPE_RESULT.fullmatch(rows[i*3])
        switches = PIPE_SWITCH.fullmatch(rows[i*3+1])
        io = PIPE_IO.fullmatch(rows[i*3+2])
        gui.require(outcome and switches and io and outcome[1] == switches[1] == io[1] == name,
                    'wrong pipe results: ' + name)
        calls = int(outcome[2])
        sw, observed, parent, child = map(int, switches.groups()[1:])
        sent, received, stalled = map(int, io.group(2, 3, 4))
        code = int(io[5], 16)
        vec = int(io[6])
        err, addr, rip = (int(v, 16) for v in io.group(7, 8, 9))
        gui.require(sw == observed and 2 <= sw <= 2048 and sw%2 == 0,
                    'unobserved or unbalanced address-space switches')
        gui.require(parent > 0 and child > 0 and parent + child + 1 == calls <= 512 and
                    sent == received, 'wrong IPC call or byte accounting')
        if name == 'private-page':
            gui.require(sent == 96 and stalled >= 1 and
                        (code, vec, err, addr, rip) == (0xc0000005, 14, 4, 0x4b000000, 0x40132b),
                        'expected child private-page isolation control')
        else:
            gui.require(sent == 2304 and stalled >= 24 and sw >= 24 and
                        (code, vec, err, addr, rip) == (81, 0, 0, 0, 0),
                        'incomplete parent/child pipe handoff')
        results[name] = dict(parent_exit=42, child_exit=code, calls=calls, parent_calls=parent,
                             child_calls=child, switches=sw, bytes=sent, stalls=stalled,
                             child_vector=vec, handles=0, reclaimed=True)
    return results


def checks(raw, entry, uefi, docs):
    if entry not in (1, 3):
        return app.checks(raw, entry, uefi, docs)
    lines = [gui.TIMESTAMP.sub('', gui.OVMF.sub('', line.rstrip('\r')))
             for line in raw.decode('utf-8', 'replace').split('\n')]
    commands = [s for s in lines if s.startswith('cmdline:')]
    gui.require(commands == ['cmdline: "' + TOKENS[entry] + '"'], 'wrong interop boot command')
    marks = [(i, s) for i, s in enumerate(lines) if s.startswith('KWIN')]
    start = len(runtime.PREFIX) + 11
    extra = marks[start:start+33]
    gui.require(len(extra) == 33 and [s for _, s in extra[:7]] == APISET,
                'wrong API-set contracts or diagnostic order')
    desktop = [i for i, s in enumerate(lines) if s.startswith('desktop: started at ')]
    gui.require(len(desktop) == 1 and extra[-1][0] < desktop[0], 'late diagnostic')
    native = native_rows([s for _, s in extra[7:23]])
    pipes = pipe_rows([s for _, s in extra[23:]])
    removed = {i for i, _ in extra}
    prior = [s.replace(EXTRA, '') if s.startswith('cmdline:') else s
             for i, s in enumerate(lines) if i not in removed]
    report = app.checks('\n'.join(prior).encode(), entry, uefi, docs)
    original = gui.inspect(raw, require_desktop=True, protect=True)
    report['m1']['serial_sha256'] = fs.sha(raw)
    gui.require(report['m1'] == original and original['ok'], 'base raw serial mismatch')
    report.update(apiset=APISET, native_tls=native, pipes=pipes)
    return report


def run(opts, report):
    boot = viewer.Boot(opts, report)
    try:
        docs, records, reader, ref = app.inspect_reader(boot.iso)
        images = viewer.inventory(boot.iso, opts.viewer, opts.signal)
        images.update(process.extra_inventory(boot.iso))
        images.update(rt.runtime_inventory(boot.iso))
        images['Reader.exe'] = reader
        images.update(inventory(boot.iso))
        report.update(menu_entry=opts.entry, mode=NAMES[opts.entry], images=images,
                      documents=records, document_control=False)
        boot.launch()
        boot.choose(opts.entry)
        if opts.entry in (1, 6):
            app.navigate(boot, ref)
        elif opts.entry == 4:
            boot.viewer()
        elif opts.entry == 5:
            boot.signal()
        boot.shutdown(sorted(TERMINALS[opts.entry]))
        report['checks'] = checks(boot.serial.read_bytes(), opts.entry, opts.uefi, docs)
        report['passed'] = True
    finally:
        boot.close()


if __name__ == '__main__':
    cli = viewer.parser_for(__doc__)
    cli.add_argument('--entry', type=int, choices=tuple(NAMES), default=1)
    sys.exit(viewer.execute(cli, run))
