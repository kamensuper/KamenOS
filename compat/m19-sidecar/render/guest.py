#!/usr/bin/env python3
"""Build/check the isolated RasterCaps PE. No browser, screen grabs or network."""
import argparse
import json
import mmap
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[3]
sys.path[:0] = [str(ROOT / 'compat/gui-test'), str(ROOT / 'compat/tests')]
import embed
from boot_guest import Monitor, digest
from check_serial import inspect, TIMESTAMP, OVMF

# Require the *exact* imported set in this source-only fixture. Keep M18's
# format, executable-entry, non-WX, NX, name and duplicate-import checks.
def validate(pe):
    embed.IMPORTS = {
        'KERNEL32.DLL': {'GetStdHandle', 'WriteFile', 'ExitProcess'},
        'GDI32.DLL': set(('BitBlt CreateCompatibleDC CreateDIBSection DeleteDC DeleteObject '
                          'GdiFlush GetDeviceCaps GetPixel SelectObject SetStretchBltMode '
                          'StretchBlt StretchDIBits').split()),
    }
    return embed.validate(pe)


def generate(app, dest):
    pe = app.read_bytes()
    validate(pe)
    with dest.open('w', encoding='ascii') as f:
        f.write('static const u8 kwin_gui_pe[] = {\n')
        for i in range(0, len(pe), 16):
            f.write(','.join('0x%02x' % byte for byte in pe[i:i+16]) + ',\n')
        f.write('};\n')
    print('RasterCaps.exe', len(pe), 'bytes, SHA-256', digest(app))


def require(ok, message):
    if not ok:
        raise ValueError(message)


def verify(raw, variant, firmware):
    audit = inspect(raw, require_desktop=True, protect=True)
    require(audit['ok'], 'KamenOS startup or protection checks failed')
    lines = [TIMESTAMP.sub('', OVMF.sub('', l.rstrip('\r')))
             for l in raw.decode('utf-8', 'replace').split('\n')]
    expected = 'UEFI' if firmware == 'uefi' else 'legacy BIOS'
    require(any(l.startswith('KamenOS ') and 'starting, firmware: ' + expected in l for l in lines),
            'wrong firmware')
    require(lines.count('cmdline: "kwin-probe kwin-protect kwin-gui"') == 1, 'wrong lab')
    require(not any(re.search('panic|triple fault|fatal exception|M19-RASTER: failed', l, re.I)
                    for l in lines), 'guest failure')
    markers = [l for l in lines if 'KWIN-GUI' in l]
    value, code = ('0', 38) if variant == 'before' else ('0x2809', 0)
    require(len(markers) == 6 and markers[:3] == [
        'KWIN-GUI: started',
        'KWIN-GUI-STDOUT: M19-RASTER: copies and pool checks passed',
        'KWIN-GUI-STDOUT: M19-RASTER: RASTERCAPS=' + value,
    ], 'wrong GDI result or duplicate run')
    m = re.fullmatch(r'KWIN-GUI: exit rc=0 cpl=3 code=(\d+) vec=128 err=0 '
                     r'rip=[0-9a-f]+ cr2=0 calls=([1-9]\d*)', markers[3])
    require(m and int(m[1]) == code, 'wrong Win64 result')
    require(markers[4:] == ['KWIN-GUI: lifecycle depth=0 peak=0 cancelled=0',
                            'KWIN-GUI: counts create=0 show=0 paint=0 input=0 close=0 '
                            'dispatch=0 rejected=0 dropped=0'], 'unexpected UI activity')
    stop = 'power: shutdown requested from a terminal'
    require(lines.count(stop) == 1 and lines.index(markers[-1]) < lines.index(stop), 'no shutdown')
    return dict(exit_code=code, rastercaps=value, cpl=3, calls=int(m[2]),
                serial_sha256=audit['serial_sha256'], matches_expected=True)


def run(opt):
    build = ROOT / 'build/m19-render' / ('guest-' + opt.variant)
    iso, app = build / 'raster.iso', build / 'RasterCaps.exe'
    kernel = build / 'build/kamenos.elf'
    source_digest = digest(build / 'win_gdi.c')
    expected_source = {
        'before': 'c42214de58f790be65fdd26e3653caec30fd6d748a0858962c46901e59dcd441',
        'after': '8655b911112f6d2deddf49b6b9d62ac5d41b547b1df2b69ba1961438cb84d3e1',
    }
    require(source_digest == expected_source[opt.variant], 'wrong raster source')
    payload, image = app.read_bytes(), kernel.read_bytes()
    validate(payload)
    with iso.open('rb') as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as media:
        start = media.find(image)
        require(start >= 0 and media.find(image, start+1) == -1, 'kernel not embedded exactly once')
        off = media.find(payload)
        require(start <= off <= start + len(image) - len(payload) and media.find(payload, off+1) == -1, 'PE not embedded exactly once')
    out = opt.out.resolve()
    out.mkdir(mode=0o700, parents=True, exist_ok=False)
    report = dict(test='RasterCaps only', variant=opt.variant, firmware=opt.firmware,
                  firefox='not tested', matches_expected=False, app_sha256=digest(app),
                  kernel_sha256=digest(kernel), gdi_sha256=source_digest, iso_sha256=digest(iso))
    cmd = ['qemu-system-x86_64', '-M', 'q35', '-accel', 'tcg', '-cpu', 'qemu64',
           '-smp', '1', '-m', '512', '-boot', 'd', '-display', 'none', '-vga', 'std',
           '-nic', 'none', '-monitor', 'none', '-qmp', 'stdio', '-no-reboot',
           '-serial', 'file:serial.log', '-drive',
           'if=ide,index=2,media=cdrom,format=raw,readonly=on,file=' + str(iso).replace(',', ',,')]
    if opt.firmware == 'uefi':
        code, template = [Path(os.environ[k]).resolve(strict=True) for k in ('OVMF_CODE', 'OVMF_VARS')]
        report.update(code_sha256=digest(code), template_sha256=digest(template))
        shutil.copyfile(template, out / 'guest-vars.fd')
        cmd += ['-drive', 'if=pflash,format=raw,unit=0,readonly=on,file=' + str(code).replace(',', ',,'),
                '-drive', 'if=pflash,format=raw,unit=1,file=guest-vars.fd']
    log = out / 'serial.log'
    p = None
    try:
        with (out / 'qemu.log').open('wb') as err:
            p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=err, cwd=out)
        monitor = Monitor(p)
        report['qemu'] = monitor.version
        deadline = time.monotonic() + 120
        while time.monotonic() < deadline:
            raw = log.read_bytes() if log.exists() else b''
            require(p.poll() is None and b'PANIC:' not in raw and b'M19-RASTER: failed' not in raw,
                    'guest failure; inspect private serial.log')
            if b'KWIN-GUI: counts' in raw and b'desktop: started at' in raw:
                break
            time.sleep(.1)
        else:
            raise TimeoutError('no GDI completion')
        time.sleep(1)
        monitor.key('ctrl', 'alt', 't', hold=90)
        time.sleep(1)
        monitor.line('poweroff')
        require(p.wait(timeout=20) == 0, 'QEMU exit status')
        require(report['iso_sha256'] == digest(iso), 'ISO changed')
        report.update(verify(log.read_bytes(), opt.variant, opt.firmware))
    finally:
        if p and p.poll() is None:
            p.terminate()
            try:
                p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait()
        (out/'report.json').write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
    print(json.dumps(report, sort_keys=True))


def controls(out):
    """Reject 12 in-memory mutations/mislabels per real boot; no new guest or files."""
    apps, count = set(), 0
    for v in ('before', 'after'):
        for fw in ('bios', 'uefi'):
            run_dir = out / (v + '-' + fw)
            report = json.loads((run_dir/'report.json').read_text())
            raw = (run_dir/'serial.log').read_bytes()
            result = verify(raw, v, fw)
            require(report['firmware'] == fw and report['variant'] == v and
                    all(report[k] == value for k, value in result.items()), 'wrong report')
            apps.add(report['app_sha256'])
            checks = [(raw.replace(a, b), v, fw) for a, b in (
                (b'RASTERCAPS=', b'RASTERCAPS=X'), (b'copies and pool checks passed', b'unrelated'),
                (b'KWIN-GUI: started', b'KWIN-GUI: started\nKWIN-GUI: started'),
                (b'KWIN-GUI: exit rc=0 cpl=3', b'KWIN-GUI: exit rc=0 cpl=0'),
                (b' code=', b' code=9'), (b'counts create=0', b'counts create=1'),
                (b'dropped=0', b'dropped=1'), (b'power: shutdown', b'no: shutdown'),
                (b'protections pass=2', b'protections pass=0'), (b'kwin-gui"', b'kwin-firefox"'))]
            checks += [(raw, 'after' if v == 'before' else 'before', fw),
                       (raw, v, 'bios' if fw == 'uefi' else 'uefi')]
            for bad, mode, firmware in checks:
                try:
                    verify(bad, mode, firmware)
                except ValueError:
                    count += 1
                else:
                    raise ValueError('bad serial control accepted')
    require(len(apps) == 1, 'probe changed between boots')
    print(f'4 reports verified; {count} altered/mislabelled controls rejected. Raster probe only.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest='mode', required=True)
    gen = modes.add_parser('embed')
    gen.add_argument('app', type=Path)
    gen.add_argument('dest', type=Path)
    boot = modes.add_parser('boot')
    boot.add_argument('variant', choices=['before', 'after'])
    boot.add_argument('firmware', choices=['bios', 'uefi'])
    boot.add_argument('out', type=Path)
    modes.add_parser('controls').add_argument('out', type=Path)
    args = parser.parse_args()
    if args.mode == 'embed':
        generate(args.app, args.dest)
    elif args.mode == 'controls':
        controls(args.out)
    else:
        run(args)
