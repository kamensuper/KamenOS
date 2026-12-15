#!/usr/bin/env python3
"""KamenOS Viewer lab: one fresh, offline QEMU boot from the actual release ISO.

--entry 1: DLL and Viewer; 2: normal; 3: DLL only; 4: Viewer only; 5: Signal.
For each entry run once on BIOS and again with --uefi. Requires Pillow and
QEMU x86-64 with TCG/PNG. No host drives, network adapter or external monitor.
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
if (HERE.parent / 'gui-test' / 'boot_gui.py').is_file():
    sys.path.insert(0, str(HERE.parent / 'gui-test'))
import boot_gui as gui
import viewer_pixels as oracle

NAMES = {1: 'dll-viewer', 2: 'normal', 3: 'dll-only', 4: 'viewer', 5: 'signal'}
TOKENS = {1: 'kwin-probe kwin-protect kwin-dll kwin-viewer', 2: '',
          3: 'kwin-probe kwin-protect kwin-dll', 4: 'kwin-probe kwin-protect kwin-viewer',
          5: 'kwin-probe kwin-protect kwin-gui'}
EVENTS = ['VIEWER-OPEN', 'VIEWER-CANYON', 'VIEWER-ZOOM', 'VIEWER-BASALT',
          'VIEWER-LARGE', 'VIEWER-RESTORED', 'VIEWER-CLOSE', 'VIEWER-DESTROY', 'VIEWER-QUIT']
LIFECYCLE = re.compile(r'KWIN-GUI: lifecycle depth=0 peak=([1-9][0-9]?) cancelled=0')
DEFAULT_SIGNAL = (HERE / 'Signal.exe' if (HERE / 'Signal.exe').is_file()
                  else HERE.parent / 'gui-test' / 'Signal.exe')
APPS = {
    'Viewer.exe': (894976, '3f311e5e99001f7cf1c7c7c267eb4fd9f4a9181f02d8e13f39589d234e92240d'),
    'Signal.exe': (8704, '65704635f62180eb35b00a60a360e6384272ab9ea4fbffbf41fe195462d02ef8'),
}


def signal_events(cycles):
    return (['STARTUP-OK', 'WINDOW-OPEN', 'PAINT-READY'] +
            ['CLICK', 'PAINT-CHANGED', 'SPACE', 'PAINT-CHANGED'] * cycles +
            ['CLOSE', 'DESTROY', 'QUIT'])


def serial_checks(raw, entry, uefi, cycles=1):
    """For the selected menu item, require the exact markers in temporal order."""
    lines = [gui.TIMESTAMP.sub('', gui.OVMF.sub('', s.rstrip('\r')))
             for s in raw.decode('utf-8', 'replace').split('\n')]
    gui.require([s for s in lines if s.startswith('cmdline:')] ==
                ['cmdline: "' + TOKENS[entry] + '"'], 'wrong menu tokens')
    gui.require(not any(s.startswith('KWIN-') and not s.startswith(
                ('KWIN-DLL:', 'KWIN-GUI:', gui.STDOUT)) for s in lines), 'unexpected diagnostic')
    if entry in (2, 3):
        return gui.serial_checks(raw, uefi=uefi, normal=entry == 2, cycles=1, dll_only=entry == 3)
    m1 = gui.inspect(raw, require_desktop=True, protect=True)
    gui.require(m1['ok'], 'PE/console/protection regression: ' + '; '.join(m1['errors']))
    fw = 'UEFI' if uefi else 'legacy BIOS'
    gui.require(any('KamenOS ' in s and 'starting, firmware: ' + fw in s for s in lines),
                'unexpected guest firmware')
    gui.require(any('falsfs: mounted' in s and 'from ram0' in s for s in lines),
                'RAM root not mounted')
    desktop = next(i for i, s in enumerate(lines) if s.startswith('desktop: started at '))
    dll = [(i, s) for i, s in enumerate(lines) if 'KWIN-DLL' in s]
    gui.require([s for _, s in dll] == (gui.DLL_LINES if entry == 1 else []),
                'missing, malformed or unexpected DLL test')
    if dll:
        gui.require(lines.index('KWIN: protections pass=2 fail=0') < dll[0][0]
                    and dll[-1][0] < desktop, 'DLL checks out of order')
    markers = [(i, s) for i, s in enumerate(lines) if 'KWIN-GUI' in s]
    gui.require(lines.count(gui.SHUTDOWN) == 1 and markers and desktop < markers[0][0]
                and markers[-1][0] < lines.index(gui.SHUTDOWN), 'window lifetime out of order')
    output = [s for _, s in markers]
    expected = signal_events(cycles) if entry == 5 else EVENTS
    gui.require(output[:-3] == [gui.STARTED] + [gui.STDOUT + e for e in expected],
                'unexpected, failed or missing application events: ' + repr(output))
    end = gui.EXIT.fullmatch(output[-3])
    life = LIFECYCLE.fullmatch(output[-2])
    gui.require(life and 1 <= int(life[1]) <= 32, 'invalid synchronous callback lifetime')
    tally = gui.COUNTS.fullmatch(output[-1])
    gui.require(end and int(end[1]) == 42 and tally, 'not a clean Win64 GUI exit')
    counts = dict(zip(('create', 'show', 'paint', 'input', 'close', 'dispatch', 'rejected', 'dropped'),
                      map(int, tally.groups())))
    gui.require(counts['create'] == counts['show'] == counts['close'] == 1,
                'wrong window count')
    minimum = (1 + 2 * cycles, 2 * cycles, 3 + 2 * cycles) if entry == 5 else (5, 2, 7)
    gui.require(all(counts[k] >= n for k, n in zip(('paint', 'input', 'dispatch'), minimum)),
                'insufficient redraws or input events')
    gui.require(not counts['rejected'] and not counts['dropped'], 'dropped or rejected requests')
    return dict(m1=m1, dll=[s for _, s in dll], cpl=3, exit_code=42, guest_stdout=expected,
                counts=counts, calls=int(end[3]), shutdown=True,
                lifecycle=dict(depth=0, peak=int(life[1]), cancelled=0))


def inventory(iso, viewer, signal):
    result = {}
    with iso.open('rb') as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as disc:
        for name, file in [('Viewer.exe', viewer), ('Signal.exe', signal)]:
            data = file.read_bytes()
            sha = hashlib.sha256(data).hexdigest()
            gui.require((len(data), sha) == APPS[name], 'unreviewed fixture ' + name)
            pos = disc.find(data)
            gui.require(pos >= 0, 'ISO missing exact ' + name)
            result[name] = dict(bytes=len(data), sha256=sha, offset_in_iso=pos)
        result.update(gui.dll_files(disc))
    return result


def desktop_pixels(image):
    """Reject stale Signal controls or Viewer pixels after the app closes."""
    for mode in ('canyon', 'zoom', 'basalt', 'large'):
        gui.require(oracle.measure(image, mode) != oracle.EXPECTED[mode],
                    'Viewer pixels remain visible after WM_DESTROY')
    return gui.pixels(image, 'desktop')


class Boot:
    """Private QMP session with timestamped serial and unmodified PNG evidence."""
    def __init__(self, opts, report):
        self.opts, self.report = opts, report
        self.out, self.iso = opts.out.resolve(), opts.iso.resolve(strict=True)
        self.serial = self.out / 'serial.log'
        self.process = self.monitor = None
        self.started = time.monotonic()

    def launch(self):
        opts = self.opts
        self.report.update(iso=self.iso.name, iso_sha256=gui.digest(self.iso),
                           firmware='uefi' if opts.uefi else 'bios', cpu=opts.cpu,
                           ram_mib=opts.ram, network=False, guest_disks=0, screenshots={},
                           firefox='not tested')
        args = [opts.qemu, '-M', 'q35', '-accel', 'tcg', '-cpu', opts.cpu, '-smp', '1',
                '-m', str(opts.ram), '-boot', 'd', '-display', 'none', '-vga', 'std',
                '-nic', 'none', '-monitor', 'none', '-qmp', 'stdio', '-no-reboot',
                '-serial', 'file:serial.log', '-drive',
                'if=ide,index=2,media=cdrom,format=raw,readonly=on,file=' +
                str(self.iso).replace(',', ',,')]
        if opts.uefi:
            gui.require(opts.ovmf_code.is_file() and opts.ovmf_vars.is_file(), 'missing OVMF')
            self.report['ovmf_code_sha256'] = gui.digest(opts.ovmf_code)
            self.report['ovmf_vars_sha256'] = gui.digest(opts.ovmf_vars)
            shutil.copyfile(opts.ovmf_vars, self.out / 'guest-vars.fd')
            args.extend(['-drive', 'if=pflash,format=raw,unit=0,readonly=on,file=' +
                         str(opts.ovmf_code.resolve()).replace(',', ',,'),
                         '-drive', 'if=pflash,format=raw,unit=1,file=guest-vars.fd'])
        with (self.out / 'qemu.log').open('wb') as err:
            self.process = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                            stderr=err, cwd=self.out)
        self.monitor = gui.Monitor(self.process)
        self.report['qemu'] = self.monitor.version

    def choose(self, entry):
        if entry != 1:
            gui.menu(self.monitor, self.out, self.opts.timeout, entry)
            # M3's menu helper labels any third-or-later selection as DLL only.
            if entry > 3:
                (self.out / 'dll-selected.png').replace(self.out / 'entry-selected.png')
        self.wait_for('desktop: started at ', timeout=self.opts.timeout)
        self.report['desktop_seconds'] = round(time.monotonic() - self.started, 2)

    def log(self):
        return self.serial.read_text(errors='replace') if self.serial.exists() else ''

    def wait_for(self, marker, timeout=15, count=1):
        until = time.monotonic() + timeout
        while time.monotonic() < until:
            current = self.log()
            if re.search(r'PANIC:|CPU exception |triple fault|KWIN-GUI-STDOUT: (?:.*-)?FAIL', current):
                raise RuntimeError('guest failure; inspect serial.log')
            if current.count(marker) >= count:
                return
            if 'KWIN-GUI: counts' in current or self.process.poll() is not None:
                raise RuntimeError('guest exited before ' + marker)
            time.sleep(0.05)
        raise TimeoutError('missing serial marker ' + marker)

    def shot(self, name, check=None):
        target = self.out / (name + '.png')
        # A WM_PAINT acknowledgement can just precede the compositor's frame.
        until = time.monotonic() + 2.5
        while True:
            self.monitor.shot(target)
            record = {'sha256': gui.digest(target)}
            if check is not None:
                try:
                    with Image.open(target) as frame:
                        record['visible'] = check(frame.convert('RGB'))
                except ValueError:
                    if time.monotonic() >= until:
                        raise
                    time.sleep(0.11)
                    continue
            self.report['screenshots'][name] = record
            return

    def viewer(self):
        m = self.monitor
        for state, action in [('canyon', None), ('zoom', lambda: gui.tap(m)),
                              ('basalt', lambda: m.key('spc', hold=65)),
                              ('large', lambda: m.key('alt', 'f10', hold=80)),
                              ('restored', lambda: m.key('alt', 'f10', hold=80))]:
            if action is not None:
                action()
            self.wait_for(gui.STDOUT + 'VIEWER-' + state.upper())
            time.sleep(0.16)
            self.shot(state, lambda image: oracle.verify(image, state))
        self.close_app()

    def signal(self, cycles=1):
        self.wait_for(gui.STDOUT + 'PAINT-READY')
        self.shot('open', lambda im: gui.pixels(im, 'ready'))
        for i in range(cycles):
            suffix = '' if not i else '-' + str(i + 1)
            gui.tap(self.monitor)
            self.wait_for(gui.STDOUT + 'PAINT-CHANGED', count=i * 2 + 1)
            self.shot('click' + suffix, lambda im: gui.pixels(im, 'received'))
            self.monitor.key('spc', hold=65)
            self.wait_for(gui.STDOUT + 'PAINT-CHANGED', count=i * 2 + 2)
            self.shot('space' + suffix, lambda im: gui.pixels(im, 'ready'))
        self.close_app()

    def close_app(self):
        self.monitor.key('alt', 'f4', hold=90)
        self.wait_for('KWIN-GUI: counts')

    def shutdown(self, filters):
        time.sleep(0.6)
        self.shot('desktop', desktop_pixels)
        m = self.monitor
        m.key('ctrl', 'alt', 't', hold=90)
        time.sleep(0.8)
        m.line('uname -a')
        for lookup in filters:
            m.line('dmesg | grep -i ' + lookup)
            self.shot('terminal-' + lookup)
        before = len(self.log())
        m.line('poweroff')
        self.report['qemu_exit'] = self.process.wait(timeout=20)
        gui.require(not self.report['qemu_exit'] and gui.SHUTDOWN in self.log()[before:],
                    'no terminal-initiated clean shutdown')
        gui.require(gui.digest(self.iso) == self.report['iso_sha256'], 'ISO changed during boot')

    def close(self):
        p, m = self.process, self.monitor
        if p and p.poll() is None:
            try:
                if m:
                    self.shot('failure')
                    m.cmd('quit')
                else:
                    p.terminate()
                p.wait(timeout=5)
            except Exception:
                if p.poll() is None:
                    p.kill()
                    p.wait(timeout=5)
        if self.serial.exists():
            self.report['serial_sha256'] = gui.digest(self.serial)
        self.report['elapsed_seconds'] = round(time.monotonic() - self.started, 2)


def run(opts, report):
    boot = Boot(opts, report)
    try:
        gui.require(opts.cycles == 1 or opts.entry == 5, '--cycles is for Signal (entry 5) only')
        gui.require(1 <= opts.cycles <= 20, '--cycles must be between 1 and 20')
        report.update(mode=NAMES[opts.entry], menu_entry=opts.entry,
                      images=inventory(boot.iso, opts.viewer, opts.signal))
        boot.launch()
        boot.choose(opts.entry)
        if opts.entry in (1, 4):
            boot.viewer()
        elif opts.entry == 5:
            report['signal_cycles'] = opts.cycles
            boot.signal(opts.cycles)
        filters = {1: ['kwin-dll', 'kwin-gui'], 2: ['desktop'], 3: ['kwin-dll'],
                   4: ['kwin-gui'], 5: ['kwin-gui']}
        boot.shutdown(filters[opts.entry])
        report['checks'] = serial_checks(boot.serial.read_bytes(), opts.entry, opts.uefi, opts.cycles)
        report['passed'] = True
    finally:
        boot.close()


def parser_for(description):
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument('iso', type=Path)
    parser.add_argument('out', type=Path, help='fresh, private output directory')
    parser.add_argument('--viewer', type=Path, default=HERE / 'Viewer.exe')
    parser.add_argument('--signal', type=Path, default=DEFAULT_SIGNAL)
    parser.add_argument('--uefi', action='store_true')
    parser.add_argument('--ovmf-code', type=Path,
                        default=os.getenv('OVMF_CODE', '/usr/share/OVMF/OVMF_CODE_4M.fd'))
    parser.add_argument('--ovmf-vars', type=Path,
                        default=os.getenv('OVMF_VARS', '/usr/share/OVMF/OVMF_VARS_4M.fd'))
    parser.add_argument('--qemu', default='qemu-system-x86_64')
    parser.add_argument('--timeout', type=int, default=90)
    parser.add_argument('--cpu', default='qemu64')
    parser.add_argument('--ram', type=int, default=512)
    return parser


def execute(parser, run_fn):
    opts = parser.parse_args()
    if not 128 <= opts.ram <= 4096 or not 1 <= opts.timeout <= 900:
        parser.error('bounds: RAM 128–4096 MiB, boot 1–900 s')
    if os.sep in opts.qemu:
        opts.qemu = str(Path(opts.qemu).resolve(strict=True))
    if opts.out.exists():
        parser.error('use a new output directory')
    opts.out.mkdir(mode=0o700, parents=True)
    report = {'passed': False, 'schema': 1}
    try:
        run_fn(opts, report)
    except Exception as exc:
        report['error'] = str(exc)
    result = json.dumps(report, indent=2, sort_keys=True)
    (opts.out / 'boot.json').write_text(result + '\n')
    print(result)
    return 0 if report['passed'] else 1


if __name__ == '__main__':
    cli = parser_for(__doc__)
    cli.add_argument('--entry', type=int, choices=tuple(NAMES), default=1)
    cli.add_argument('--cycles', type=int, default=1, help='Signal mouse+keyboard cycles (1 to 20)')
    sys.exit(execute(cli, run))
