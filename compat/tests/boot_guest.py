#!/usr/bin/env python3
"""Boot an unmodified KamenOS ISO in an offline, disposable QEMU guest.

Requires Python 3.9+, qemu-system-x86_64 with TCG and PNG support; optional OVMF.
No KVM, network, persistent guest disk, host directory, external QMP listener or root.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import select
import shutil
import subprocess
import sys
import time

class Monitor:
    """One QMP stream tied to this child process; do not expose a server."""
    def __init__(self, process):
        self.p = process
        self.pending = b''
        self.version = self.read()['QMP']['version']
        self.cmd('qmp_capabilities')

    def read(self, timeout=30):
        deadline = time.monotonic() + timeout
        while b'\n' not in self.pending:
            delay = max(0, deadline - time.monotonic())
            if not select.select([self.p.stdout], [], [], delay)[0]:
                raise TimeoutError('No QMP response')
            block = os.read(self.p.stdout.fileno(), 65536)
            if not block:
                raise RuntimeError(f'QEMU stopped: status {self.p.poll()}')
            self.pending += block
        line, self.pending = self.pending.split(b'\n', 1)
        return json.loads(line.decode())

    def cmd(self, name, **args):
        data = json.dumps({'execute': name, 'arguments': args}) + '\n'
        self.p.stdin.write(data.encode())
        self.p.stdin.flush()
        while True:
            result = self.read()
            if 'return' in result:
                return result['return']
            if 'error' in result:
                raise RuntimeError(f"QMP {name}: {result['error']}")

    def key(self, *names, hold=55):
        self.cmd('send-key', keys=[dict(type='qcode', data=k) for k in names],
                 **{'hold-time': hold})
        time.sleep(0.10)

    def line(self, text):
        # Deliberately limited to the hard-coded, non-destructive guest commands below.
        for ch in text:
            if ch == '|':
                self.key('shift', 'backslash')
            else:
                self.key({' ': 'spc', '-': 'minus'}.get(ch, ch))
        self.key('ret')
        time.sleep(0.35)

    def shot(self, path):
        self.cmd('screendump', filename=str(path), format='png')
        if not path.read_bytes().startswith(b'\x89PNG\r\n\x1a\n'):
            raise RuntimeError('Invalid screenshot')

def digest(path):
    sha = hashlib.sha256()
    with path.open('rb') as f:
        for buf in iter(lambda: f.read(1024 * 1024), b''):
            sha.update(buf)
    return sha.hexdigest()

def perform(opts, report):
    out = opts.out.resolve()
    serial = out / 'serial.log'
    iso = opts.iso.resolve(strict=True)
    if not iso.is_file():
        raise ValueError('Provide a regular, bootable ISO file')
    report.update(iso=iso.name, iso_sha256=digest(iso), firmware='uefi' if opts.ovmf_code else 'bios',
                  mode='diagnostic' if opts.diagnostic else 'normal', ram_mib=opts.ram, cpu=opts.cpu,
                  protections=opts.protect, network=False, guest_disks=0, keyboard_verified=False)
    args = [opts.qemu, '-M', 'q35', '-accel', 'tcg', '-cpu', opts.cpu, '-smp', '1',
            '-m', str(opts.ram), '-boot', 'd', '-display', 'none', '-vga', 'std',
            '-nic', 'none', '-monitor', 'none', '-qmp', 'stdio', '-no-reboot',
            '-serial', 'file:serial.log', '-drive',
            'if=ide,index=2,media=cdrom,format=raw,readonly=on,file=' + str(iso).replace(',', ',,')]
    if opts.ovmf_code:
        if not opts.ovmf_code.is_file() or not opts.ovmf_vars.is_file():
            raise ValueError('Provide two regular OVMF firmware files')
        report['ovmf_code_sha256'] = digest(opts.ovmf_code)
        report['ovmf_vars_sha256'] = digest(opts.ovmf_vars)
        shutil.copyfile(opts.ovmf_vars, out / 'guest-vars.fd')
        args.extend(['-drive', 'if=pflash,format=raw,unit=0,readonly=on,file=' +
                     str(opts.ovmf_code.resolve(strict=True)).replace(',', ',,'),
                     '-drive', 'if=pflash,format=raw,unit=1,file=guest-vars.fd'])
    p = mon = None
    t0 = time.monotonic()
    def log():
        return serial.read_text(errors='replace') if serial.exists() else ''
    try:
        with (out / 'qemu.log').open('wb') as err:
            p = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                 stderr=err, cwd=out)
        mon = Monitor(p)
        report['qemu'] = mon.version
        while time.monotonic() - t0 < opts.timeout:
            text = log()
            if re.search(r'\bpanic\b|triple fault|fatal exception', text, re.I):
                raise RuntimeError('KamenOS reported a fatal error')
            if p.poll() is not None:
                raise RuntimeError('Guest stopped before the desktop')
            if 'desktop: started at' in text:
                break
            time.sleep(0.1)
        else:
            raise TimeoutError('Boot timed out; inspect serial.log and failure.png')
        report['desktop_seconds'] = round(time.monotonic() - t0, 2)
        time.sleep(1.0)
        mon.shot(out / 'desktop.png')
        report['desktop_sha256'] = digest(out / 'desktop.png')
        if not opts.no_input:
            mon.key('ctrl', 'alt', 't', hold=90)
            time.sleep(1.0)
            mon.line('uname -a')
            mon.line('dmesg | grep -i ' + ('kwin' if opts.diagnostic else 'desktop'))
            time.sleep(0.7)
            mon.shot(out / 'terminal.png')
            report['terminal_sha256'] = digest(out / 'terminal.png')
            # Only the ephemeral guest has this keyboard. KamenOS handles the shutdown
            # command itself, printing a fresh terminal-specific serial marker.
            before = len(log())
            mon.line('poweroff')
            status = p.wait(timeout=20)
            report['qemu_exit'] = status
            if status or 'power: shutdown requested from a terminal' not in log()[before:]:
                raise RuntimeError('No verified terminal shutdown after keyboard input')
            report['keyboard_verified'] = True
        text = log()
        expected_fw = 'UEFI' if opts.ovmf_code else 'legacy BIOS'
        if f'firmware: {expected_fw}' not in text:
            raise RuntimeError('Unexpected guest firmware')
        if 'falsfs: mounted' not in text or 'from ram0' not in text:
            raise RuntimeError('No valid RAM root filesystem')
        if opts.diagnostic and not re.search(r'KWIN: summary pass=[1-9]\d* fail=0\b', text):
            raise RuntimeError('No passing diagnostic summary')
        if opts.protect and 'KWIN: protections pass=2 fail=0' not in text:
            raise RuntimeError('No passing protection summary')
        if not opts.diagnostic and 'KWIN:' in text:
            raise RuntimeError('Opt-in Win64 diagnostics appeared on a normal boot')
        if opts.checker:
            check = [sys.executable, '-B', str(opts.checker.resolve()), str(serial), '--json',
                     '--require-desktop' if opts.diagnostic else '--normal']
            if opts.protect:
                check.append('--protect')
            result = subprocess.run(check, capture_output=True, timeout=30, check=False)
            (out / 'checked.json').write_bytes(result.stdout)
            (out / 'checked.err').write_bytes(result.stderr)
            if result.returncode:
                raise RuntimeError('Serial protocol validation failed; inspect checked.json')
            schema = json.loads(result.stdout)
            if not (schema['ok'] and schema['desktop'] and schema['serial_sha256'] == digest(serial)
                    and schema['mode'] == report['mode'] and schema.get('protect', False) == opts.protect):
                raise RuntimeError('Checker result does not match the boot')
            report['checked_protocol'] = True
        if digest(iso) != report['iso_sha256']:
            raise RuntimeError('ISO changed while the guest was running')
        report['serial_sha256'] = digest(serial)
        report['passed'] = True
    except Exception:
        if mon and p.poll() is None:
            try:
                mon.shot(out / 'failure.png')
            except Exception:
                pass
        raise
    finally:
        if p and p.poll() is None:
            try:
                if mon:
                    mon.cmd('quit')
                else:
                    p.terminate()
                p.wait(timeout=5)
            except Exception:
                if p.poll() is None:
                    p.terminate()
                    p.wait(timeout=10)
        report['elapsed_seconds'] = round(time.monotonic() - t0, 2)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('iso', type=Path)
    parser.add_argument('out', type=Path, help='New private output directory')
    parser.add_argument('--qemu', default='qemu-system-x86_64')
    parser.add_argument('--ram', type=int, default=512)
    parser.add_argument('--cpu', default='max,la57=off,+nx')
    parser.add_argument('--timeout', type=int, default=120)
    parser.add_argument('--ovmf-code', type=Path)
    parser.add_argument('--ovmf-vars', type=Path)
    parser.add_argument('--diagnostic', action='store_true', help='Expect opt-in Win64 summary')
    parser.add_argument('--protect', action='store_true', help='Expect opt-in NX and read-only tests (implies --diagnostic)')
    parser.add_argument('--checker', type=Path, nargs='?', const=Path(__file__).with_name('check_serial.py'),
                        help='Also validate exact serial markers (default: sibling check_serial.py)')
    parser.add_argument('--no-input', action='store_true', help='Boot only; skip keyboard proof')
    opts = parser.parse_args()
    if opts.protect:
        opts.diagnostic = True
    if bool(opts.ovmf_code) != bool(opts.ovmf_vars):
        parser.error('Supply both --ovmf-code and --ovmf-vars for UEFI')
    if not 128 <= opts.ram <= 4096 or not 1 <= opts.timeout <= 900:
        parser.error('RAM must be 128–4096 MiB, boot timeout 1–900 s')
    if os.sep in opts.qemu:
        opts.qemu = str(Path(opts.qemu).resolve(strict=True))
    if opts.checker and not opts.checker.is_file():
        parser.error('Provide a regular check_serial.py path')
    if opts.out.exists():
        parser.error('Output directory already exists. Choose a new path.')
    opts.out.mkdir(mode=0o700, parents=True, exist_ok=False)
    report = {'passed': False, 'checked_protocol': False}
    try:
        perform(opts, report)
    except Exception as exc:
        report['error'] = str(exc)
    output = json.dumps(report, indent=2, sort_keys=True)
    (opts.out / 'boot.json').write_text(output + '\n')
    print(output)
    return 0 if report['passed'] else 1

if __name__ == '__main__':
    sys.exit(main())
