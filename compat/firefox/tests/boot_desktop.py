#!/usr/bin/env python3
"""Measure the signed EXE's optional desktop binding, not browser success.
Requires a private bootable kwin-firefox-desktop-iso and a fresh output directory.
QEMU TCG only, no networking, no physical disks or host-mounted shares.
"""
import argparse
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'tests'))
from boot_guest import Monitor, digest


def require(ok, reason):
    if not ok:
        raise RuntimeError(reason)


def run(iso, out, args):
    out.mkdir(mode=0o700, parents=True, exist_ok=False)
    serial = out / 'serial.log'
    cmd = [args.qemu, '-M', 'q35', '-accel', 'tcg', '-cpu', 'max,la57=off,+nx,+rdrand',
           '-smp', '1', '-m', '512', '-boot', 'd', '-display', 'none', '-vga', 'std',
           '-nic', 'none', '-monitor', 'none', '-qmp', 'stdio', '-no-reboot',
           '-serial', 'file:serial.log', '-drive',
           'if=ide,index=2,media=cdrom,format=raw,readonly=on,file=' + str(iso).replace(',', ',,')]
    if args.ovmf_code:
        shutil.copyfile(args.ovmf_vars, out / 'guest-vars.fd')
        cmd.extend(['-drive', 'if=pflash,format=raw,unit=0,readonly=on,file=' +
                    str(args.ovmf_code.resolve(strict=True)).replace(',', ',,'),
                    '-drive', 'if=pflash,format=raw,unit=1,file=guest-vars.fd'])
    with (out / 'qemu.log').open('wb') as err:
        proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                stderr=err, cwd=out)
    try:
        monitor = Monitor(proc)
        deadline = time.monotonic() + 90
        while time.monotonic() < deadline:
            text = serial.read_text(errors='replace') if serial.exists() else ''
            require(not re.search(r'\bpanic\b|triple fault|fatal exception', text, re.I),
                    'guest failure, inspect serial.log')
            require(proc.poll() is None, 'guest stopped before EXE returned')
            if 'KWIN-EXE: STOP stage=' in text:
                break
            time.sleep(.1)
        else:
            raise TimeoutError('no terminal EXE result; inspect serial.log')
        firmware = 'UEFI' if args.ovmf_code else 'legacy BIOS'
        require('firmware: ' + firmware in text, 'wrong firmware')
        require(text.count('desktop: started at') == 1 and
                text.index('desktop: started at') < text.index('KWIN-EXE: STOP stage='),
                'isolated early-boot image, not post-desktop')
        time.sleep(.45)
        monitor.shot(out / 'desktop-after-stop.png')
        monitor.key('ctrl', 'alt', 't', hold=90)
        time.sleep(.8)
        monitor.line('poweroff')
        require(proc.wait(timeout=20) == 0, 'QEMU did not exit cleanly')
        text = serial.read_text(errors='replace')
        require('power: shutdown requested from a terminal' in text, 'no verified keyboard shutdown')
        stop = re.findall(r'KWIN-EXE: STOP stage=([^\r\n]+)', text)
        phase = re.findall(r'KWIN-EXE: phase=([^\r\n]+)', text)
        starts = re.findall(r'KWIN-UI: bound=1 primary=(\d+) exe-delay=(\d+) moz-delay=(\d+)', text)
        ends = re.findall(r'KWIN-UI: calls=(\d+) peeks=(\d+) default=(\d+) returns=(\d+) '
                          r'created=(\d+) shown=(\d+) painted=(\d+) idle=(\d+)', text)
        report = {'firmware': firmware, 'iso_sha256': digest(iso), 'qemu': monitor.version,
                  'keyboard_shutdown': True, 'browser_verified': False,
                  'binding': starts, 'exit': stop, 'phase': phase, 'ui_counts': ends,
                  'applications': re.findall(r'KWIN-EXE: application ([^\r\n]+)', text)}
        (out / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
        print(json.dumps(report))
        require(len(stop)==1 and 'reclaimed=1' in stop[0], 'launched twice or failed cleanup')
        require(len(starts)==1 and int(starts[0][0]) and starts[0][2]=='6' and
                text.index('KWIN-UI: bound=1') > text.index('desktop: started at'),
                'signed desktop binding not reached')
        require(len(ends)==1 and ends[0][-1]=='1', 'UI failed or callback still pending at exit')
        for slot, pc in ((1,'140034a80'), (2,'140038120')):
            require(any(a.startswith(f'slot={slot} attach=1 target={pc} status=0 cs=23 ') and
                        'returned=1' in a for a in report['applications']),
                    'missing primary EXE TLS return')
        require(any(re.search(r'^slot=0 attach=1 target=14003aeb0 status=[0-9]+ cs=23 .*calls=[1-9]',
                              a) for a in report['applications']), 'primary EXE entry not observed')
        values = list(map(int, ends[0]))
        require(values[0]==values[1]+values[2], 'unexpected desktop import')
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--iso', type=Path, required=True)
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--qemu', default='qemu-system-x86_64')
    parser.add_argument('--ovmf-code', type=Path)
    parser.add_argument('--ovmf-vars', type=Path)
    args = parser.parse_args()
    require(bool(args.ovmf_code)==bool(args.ovmf_vars), 'provide both OVMF files')
    if args.ovmf_code:
        require(args.ovmf_code.is_file() and args.ovmf_vars.is_file(), 'regular OVMF files needed')
    iso = args.iso.resolve(strict=True)
    require(iso.is_file(), 'regular ISO needed')
    run(iso, args.out.resolve(), args)


if __name__ == '__main__':
    main()
