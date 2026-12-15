#!/usr/bin/env python3
"""Boot one unmodified KamenOS GUI Lab ISO in offline QEMU and verify real input.

The default clicks Signal, presses Space, and closes with Alt+F4. --normal
selects entry 2 of the same ISO and must never start Windows diagnostics.
Use --dll for the M3 combined release (including its --normal check), or
--dll-only to exercise its third menu choice without opening Signal.
Requires Python 3.9+, Pillow, QEMU with TCG/PNG and (for --uefi) OVMF.
"""
import argparse
import hashlib
import json
import mmap
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time

from PIL import Image

HERE = Path(__file__).resolve().parent
if (HERE.parent / 'tests' / 'boot_guest.py').is_file():
    sys.path.insert(0, str(HERE.parent / 'tests'))
from boot_guest import Monitor, digest
from check_serial import inspect, TIMESTAMP, OVMF

STARTED = 'KWIN-GUI: started'
STDOUT = 'KWIN-GUI-STDOUT: '
EXIT = re.compile(r'KWIN-GUI: exit rc=0 cpl=3 code=(\d+) vec=128 err=0 '
                  r'rip=([0-9a-f]+) cr2=0 calls=([1-9]\d*)')
COUNTS = re.compile(r'KWIN-GUI: counts create=(\d+) show=(\d+) paint=(\d+) '
                    r'input=(\d+) close=(\d+) dispatch=(\d+) rejected=(\d+) dropped=(\d+)')
SHUTDOWN = 'power: shutdown requested from a terminal'
AMBER, MINT, INK = (255, 190, 85), (74, 226, 189), (15, 29, 48)


def require(value, explanation):
    if not value:
        raise ValueError(explanation)


# Exact self-authored M3 files in compat/dll/fixtures. Verify the ISO without
# requiring extra DLLs to be installed in the host or adjacent to the runner.
DLL_FILES = {
    'arith.dll': (5120, '536f875bda1e2d600c460067d209585718b8bbd5753748d3584bbc80a92b9f52'),
    'client-static.exe': (3584, '9dac160af05e7cbd794e3d57f712f2d6d51bc8f12211e2d559caaed8ead94d57'),
    'client-dynamic.exe': (5120, '72db5f902c249e5ef3c726ee81c4479fbcb19c2cbdd5f9c4210ea69bae2ae362'),
}
DLL_LINES = [
    'KWIN-DLL: begin',
    'KWIN-DLL: static pass cpl=3 exit=42 imports=5 apis=0 by-name=0 by-ordinal=0 bytes=12',
    'KWIN-DLL: static preferred=180000000 mapped=181000000 pointer=181003000 modules=3 output=KWIN-DLL-OK',
    'KWIN-DLL: dynamic pass cpl=3 exit=42 imports=18 apis=fff by-name=1 by-ordinal=1 bytes=12',
    'KWIN-DLL: dynamic preferred=180000000 mapped=181000000 pointer=181003000 modules=3 output=KWIN-DLL-OK',
    'KWIN-DLL: summary pass=2 fail=0',
]


def dll_files(disc):
    found = {}
    pos = disc.find(b'MZ')
    while pos >= 0 and len(found) < len(DLL_FILES):
        for name, (size, sha) in DLL_FILES.items():
            if name not in found and hashlib.sha256(disc[pos:pos + size]).hexdigest() == sha:
                found[name] = dict(offset_in_iso=pos, bytes=size, sha256=sha)
        pos = disc.find(b'MZ', pos + 2)
    require(set(found) == set(DLL_FILES), 'missing or stale M3 DLL/client images')
    return found


def serial_checks(raw, *, uefi, normal, cycles, dll=False, dll_only=False):
    """Check a complete, single-boot transcript, not merely a success substring."""
    m1 = inspect(raw, normal=normal, require_desktop=True, protect=not normal)
    require(m1['ok'], 'M1 regression: ' + '; '.join(m1['errors']))
    lines = [TIMESTAMP.sub('', OVMF.sub('', line.rstrip('\r')))
             for line in raw.decode('utf-8', 'replace').split('\n')]
    expected_fw = 'UEFI' if uefi else 'legacy BIOS'
    require(any('KamenOS ' in s and 'starting, firmware: ' + expected_fw in s for s in lines),
            'wrong firmware')
    require(any('falsfs: mounted' in s and 'from ram0' in s for s in lines),
            'guest did not mount a RAM root')
    require(lines.count(SHUTDOWN) == 1, 'no unique terminal shutdown')
    desktop = next(i for i, s in enumerate(lines) if s.startswith('desktop: started at '))
    shutdown = lines.index(SHUTDOWN)
    require(desktop < shutdown, 'desktop was not usable before shutdown')
    gui = [(i, s) for i, s in enumerate(lines) if 'KWIN-GUI' in s]
    dll_events = [(i, s) for i, s in enumerate(lines) if 'KWIN-DLL' in s]
    if normal:
        require(not dll_events, 'normal boot ran the DLL diagnostic')
        require(not gui and not any('kwin-' in s for s in lines if s.startswith('cmdline:')),
                'normal menu entry started an opt-in lab')
        return dict(m1=m1, gui=False, shutdown=True)
    if dll or dll_only:
        require([s for _, s in dll_events] == DLL_LINES, 'missing, failed or unexpected DLL event')
        last_protection = lines.index('KWIN: protections pass=2 fail=0')
        require(last_protection < dll_events[0][0] and dll_events[-1][0] < desktop,
                'DLL execution must follow protections and precede the desktop')
        cmd = 'cmdline: "kwin-probe kwin-protect kwin-dll' + ('' if dll_only else ' kwin-gui') + '"'
        require(lines.count(cmd) == 1, 'wrong lab menu entry or command line')
        if dll_only:
            require(not gui, 'unexpected GUI in DLL-only mode')
            return dict(m1=m1, gui=False, shutdown=True, dll=DLL_LINES)
    else:
        require(not dll_events, 'unexpected DLL transcript; select --dll for the combined lab')
    require(gui and desktop < gui[0][0] and gui[-1][0] < shutdown, 'GUI lifetime out of order')
    entries = [s for _, s in gui]
    app = ['STARTUP-OK', 'WINDOW-OPEN', 'PAINT-READY']
    app += ['CLICK', 'PAINT-CHANGED', 'SPACE', 'PAINT-CHANGED'] * cycles
    app += ['CLOSE', 'DESTROY', 'QUIT']
    require(entries[:-2] == [STARTED] + [STDOUT + s for s in app],
            'missing, repeated, failed or unexpected GUI event: ' + repr(entries))
    end = EXIT.fullmatch(entries[-2])
    require(end and int(end[1]) == (42 if cycles else 0), 'unexpected CPL/exit status')
    counts = COUNTS.fullmatch(entries[-1])
    require(counts, 'missing GUI counters')
    c = dict(zip(('create', 'show', 'paint', 'input', 'close', 'dispatch', 'rejected', 'dropped'),
                 map(int, counts.groups())))
    require(c['create'] == c['show'] == c['close'] == 1, 'bad window lifecycle')
    require(c['paint'] >= 1 + 2 * cycles and c['input'] >= 2 * cycles and
            c['dispatch'] >= 3 + 2 * cycles, 'missing paints or dispatched input')
    require(c['rejected'] == c['dropped'] == 0, 'dropped or rejected API operations')
    return dict(m1=m1, gui=True, shutdown=True, dll=DLL_LINES if dll else [], guest_stdout=app, cpl=3,
                exit_code=int(end[1]), calls=int(end[3]), counts=c)


def color_count(image, rgb):
    # RGB triples must stay aligned, not merely occur as a byte substring.
    return next((n for n, col in image.getcolors(image.width * image.height)
                 if col == rgb), 0)


def pixels(image, state):
    """Measure the real application control, text, and 12-bar GDI pulse."""
    require(image.size == (1024, 768), 'test requires the lab’s fixed 1024x768 mode')
    # Granite centres a 480x280 client beneath a 26px title bar.
    pad = image.crop((296, 335, 728, 453))
    bars = image.crop((550, 340, 700, 450))
    label = image.crop((311, 358, 536, 423))
    values = dict(amber=color_count(pad, AMBER), mint=color_count(pad, MINT),
                  pulse=color_count(bars, INK), lettering=color_count(label, INK))
    if state == 'desktop':
        require(values['amber'] + values['mint'] < 500 and values['pulse'] < 250,
                'the application is still visible')
    else:
        active = state == 'received'
        require(values['mint' if active else 'amber'] > 40000 and
                values['amber' if active else 'mint'] < 500, 'wrong panel colour')
        require(values['lettering'] > 300, 'missing title text')
        require((1800 < values['pulse'] < 2800) if active else (300 < values['pulse'] < 850),
                'unexpected pulse shape')
    return values


def menu(monitor, out, timeout, entry=2):
    """Observe Limine's menu first. Never send a blindly timed firmware key."""
    until = time.monotonic() + timeout
    png = out / 'menu.png'
    while time.monotonic() < until:
        monitor.shot(png)
        with Image.open(png) as frame:
            rgb = frame.convert('RGB')
        if color_count(rgb, (0, 170, 0)) > 1300 and color_count(rgb, (0, 170, 170)) > 300:
            time.sleep(0.20)
            for _ in range(entry - 1):
                monitor.key('down', hold=65)
                time.sleep(0.16)
            monitor.shot(out / ('normal-selected.png' if entry == 2 else 'dll-selected.png'))
            monitor.key('ret', hold=65)
            return
        time.sleep(0.10)
    raise TimeoutError('No boot menu found; did this ISO skip Limine?')


def tap(monitor):
    for down in (True, False):
        monitor.cmd('input-send-event',
                    events=[dict(type='btn', data=dict(button='left', down=down))])
        time.sleep(0.12)


def click_x(monitor):
    # Fresh 1024x768 Granite session: (512,384) to the X centred at (737,244).
    # Slow relative PS/2 packets avoid pointer acceleration, not guest memory edits.
    x, y = 225, -140
    while x or y:
        dx, dy = min(4, x), max(-4, y)
        events = [dict(type='rel', data=dict(axis=k, value=v))
                  for k, v in (('x', dx), ('y', dy)) if v]
        monitor.cmd('input-send-event', events=events)
        time.sleep(0.040)
        x, y = x - dx, y - dy
    time.sleep(0.14)
    tap(monitor)


def run(opts, report):
    out, iso = opts.out.resolve(), opts.iso.resolve(strict=True)
    mode = ('normal' if opts.normal else 'dll-only' if opts.dll_only else
            'dll-gui' if opts.dll else 'gui')
    menu_entry = 2 if opts.normal else 3 if opts.dll_only else 1
    report.update(iso=iso.name, iso_sha256=digest(iso),
                  firmware='uefi' if opts.uefi else 'bios', cpu=opts.cpu,
                  mode=mode, menu_entry=menu_entry,
                  ram_mib=opts.ram, guest_disks=0, network=False, firefox='not tested',
                  cycles=0 if opts.normal or opts.dll_only else opts.cycles, screenshots={})
    if opts.app:
        app = opts.app.read_bytes()
        require(len(app) >= 512 and app[:2] == b'MZ', 'invalid Signal.exe')
        with iso.open('rb') as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as disc:
            offset = disc.find(app)
            require(offset >= 0, 'the ISO does not embed this Signal.exe')
            if opts.dll or opts.dll_only:
                report['dll_images'] = dll_files(disc)
        report.update(app_sha256=digest(opts.app), app_offset_in_iso=offset)
    args = [opts.qemu, '-M', 'q35', '-accel', 'tcg', '-cpu', opts.cpu, '-smp', '1',
            '-m', str(opts.ram), '-boot', 'd', '-display', 'none', '-vga', 'std',
            '-nic', 'none', '-monitor', 'none', '-qmp', 'stdio', '-no-reboot',
            '-serial', 'file:serial.log', '-drive',
            'if=ide,index=2,media=cdrom,format=raw,readonly=on,file=' + str(iso).replace(',', ',,')]
    if opts.uefi:
        require(opts.ovmf_code.is_file() and opts.ovmf_vars.is_file(), 'missing OVMF firmware')
        report['ovmf_code_sha256'] = digest(opts.ovmf_code)
        report['ovmf_vars_sha256'] = digest(opts.ovmf_vars)
        shutil.copyfile(opts.ovmf_vars, out / 'guest-vars.fd')
        args.extend(['-drive', 'if=pflash,format=raw,unit=0,readonly=on,file=' +
                     str(opts.ovmf_code.resolve()).replace(',', ',,'),
                     '-drive', 'if=pflash,format=raw,unit=1,file=guest-vars.fd'])
    p = m = None
    t0 = time.monotonic()
    serial = out / 'serial.log'

    def log():
        return serial.read_text(errors='replace') if serial.exists() else ''

    def await_line(marker, n=1, timeout=12):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            text = log()
            if re.search(r'PANIC:|CPU exception |triple fault|KWIN-GUI-STDOUT: FAIL-', text):
                raise RuntimeError('Guest reported a failure; inspect serial.log')
            if text.count(marker) >= n:
                return
            if 'KWIN-GUI: counts' in text or p.poll() is not None:
                raise RuntimeError('guest exited before ' + marker)
            time.sleep(0.05)
        raise TimeoutError('did not observe ' + marker)

    def shot(name, state=None):
        target = out / (name + '.png')
        m.shot(target)
        record = report['screenshots'][name] = dict(sha256=digest(target))
        if state is not None:
            with Image.open(target) as frame:
                record.update(state=state, pixels=pixels(frame.convert('RGB'), state))

    try:
        with (out / 'qemu.log').open('wb') as err:
            p = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                 stderr=err, cwd=out)
        m = Monitor(p)
        report['qemu'] = m.version
        if menu_entry > 1:
            menu(m, out, opts.timeout, menu_entry)
            report['menu_selection_sent'] = True
        await_line('desktop: started at ', timeout=opts.timeout)
        report['desktop_seconds'] = round(time.monotonic() - t0, 2)
        if not opts.normal and not opts.dll_only:
            await_line(STDOUT + 'PAINT-READY')
            time.sleep(0.4)
            shot('open', 'ready')
            for i in range(opts.cycles):
                tap(m)
                await_line(STDOUT + 'PAINT-CHANGED', 2 * i + 1)
                time.sleep(0.10)
                shot('click' if i == 0 else f'click-{i+1}', 'received')
                m.key('spc', hold=65)
                await_line(STDOUT + 'PAINT-CHANGED', 2 * i + 2)
                time.sleep(0.12)
                shot('space' if i == 0 else f'space-{i+1}', 'ready')
            if opts.close_x:
                click_x(m)
            else:
                m.key('alt', 'f4', hold=90)
            report['close_method'] = 'titlebar X' if opts.close_x else 'Alt+F4'
            await_line('KWIN-GUI: counts')
        time.sleep(0.58)
        shot('desktop', 'desktop')
        m.key('ctrl', 'alt', 't', hold=90)
        time.sleep(0.8)
        m.line('uname -a')
        if (opts.dll or opts.dll_only) and not opts.normal:
            m.line('dmesg | grep -i kwin-dll')
            shot('dll-terminal')
        if not opts.dll_only:
            m.line('dmesg | grep -i ' + ('desktop' if opts.normal else 'kwin-gui'))
        time.sleep(0.35)
        shot('terminal')
        before = len(log())
        m.line('poweroff')
        report['qemu_exit'] = p.wait(timeout=20)
        require(not report['qemu_exit'] and SHUTDOWN in log()[before:], 'no terminal shutdown')
        report['checks'] = serial_checks(serial.read_bytes(), uefi=opts.uefi, normal=opts.normal,
                                         cycles=opts.cycles, dll=opts.dll, dll_only=opts.dll_only)
        require(digest(iso) == report['iso_sha256'], 'ISO changed during boot')
        report['passed'] = True
    except Exception:
        if m and p.poll() is None:
            try:
                shot('failure')
            except Exception:
                pass
        raise
    finally:
        if p and p.poll() is None:
            try:
                if m:
                    m.cmd('quit')
                else:
                    p.terminate()
                p.wait(timeout=5)
            except Exception:
                if p.poll() is None:
                    p.kill()
                    p.wait(timeout=5)
        if serial.exists():
            report['serial_sha256'] = digest(serial)
        report['elapsed_seconds'] = round(time.monotonic() - t0, 2)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('iso', type=Path)
    parser.add_argument('out', type=Path, help='fresh, private output directory')
    parser.add_argument('--app', type=Path, default=HERE / 'Signal.exe',
                        help='exact Signal.exe bytes to verify within the ISO')
    parser.add_argument('--normal', action='store_true', help='choose second menu entry, no lab')
    parser.add_argument('--dll', action='store_true', help='verify M3 combined DLL and GUI ISO')
    parser.add_argument('--dll-only', action='store_true', help='choose M3 menu entry 3, DLL lab only')
    parser.add_argument('--uefi', action='store_true', help='use a fresh private OVMF variable store')
    parser.add_argument('--ovmf-code', type=Path,
                        default=os.getenv('OVMF_CODE', '/usr/share/OVMF/OVMF_CODE_4M.fd'))
    parser.add_argument('--ovmf-vars', type=Path,
                        default=os.getenv('OVMF_VARS', '/usr/share/OVMF/OVMF_VARS_4M.fd'))
    parser.add_argument('--qemu', default='qemu-system-x86_64')
    parser.add_argument('--timeout', type=int, default=90)
    parser.add_argument('--cpu', default='qemu64')
    parser.add_argument('--ram', type=int, default=512)
    parser.add_argument('--cycles', type=int, default=1, help='click/Space rounds; 0 tests early close')
    parser.add_argument('--close-x', action='store_true', help='use the native titlebar close button')
    opts = parser.parse_args()
    if not 128 <= opts.ram <= 4096 or not 1 <= opts.timeout <= 900 or not 0 <= opts.cycles <= 16:
        parser.error('bounds: RAM 128–4096 MiB, boot 1–900 s, cycles 0–16')
    if opts.dll_only and (opts.dll or opts.normal):
        parser.error('--dll-only cannot be combined with --normal or --dll')
    if (opts.normal or opts.dll_only) and (opts.close_x or opts.cycles != 1):
        parser.error('selected mode does not have a GUI test application')
    if os.sep in opts.qemu:
        opts.qemu = str(Path(opts.qemu).resolve(strict=True))
    if opts.out.exists():
        parser.error('use a new output directory')
    opts.out.mkdir(mode=0o700, parents=True)
    report = {'passed': False, 'schema': 1}
    try:
        run(opts, report)
    except Exception as exc:
        report['error'] = str(exc)
    result = json.dumps(report, indent=2, sort_keys=True)
    (opts.out / 'boot.json').write_text(result + '\n')
    print(result)
    return 0 if report['passed'] else 1


if __name__ == '__main__':
    sys.exit(main())
