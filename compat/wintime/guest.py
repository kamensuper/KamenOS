#!/usr/bin/env python3
"""Build a separate, clock-only test ISO in a fresh source copy; no disk or network."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]


def digest(path):
    h = hashlib.sha256()
    with path.open('rb') as f:
        for part in iter(lambda: f.read(1024 * 1024), b''):
            h.update(part)
    return h.hexdigest()


def prepare(source, out, jobs):
    # No prebuilt rootfs, kernel or guest executables are used as input.
    for name in ('Makefile', 'linker.ld', 'limine.conf'):
        shutil.copyfile(ROOT / name, source / name)
    for name in ('kernel', 'tools', 'ports', 'rootfs', 'limine', 'compat', 'vendor'):
        shutil.copytree(ROOT / name, source / name,
                        ignore=shutil.ignore_patterns('build', '__pycache__', '*.pyc'))
    def run(*cmd):
        subprocess.run(cmd, check=True, cwd=source)
    run('make', '-s', '-C', 'compat/wintime', 'fixture')
    app = source / 'build/wintime/clock.exe'
    shutil.copyfile(app, out / 'clock.exe')
    shutil.copyfile(app.with_name('clock-imports.txt'), out / 'clock-imports.txt')
    # Override only the embedded PE fixture, not the kernel's loader, services
    # or existing GUI test files. The process name in this lab is a test label.
    header = source / 'build/kwin-gui/fixture.h'
    header.parent.mkdir(exist_ok=True)
    data = app.read_bytes()
    header.write_text('static const unsigned char kwin_gui_pe[] = {\n' +
                      ','.join(map(str, data)) + '\n};\n')
    run('make', '-s', '-j' + str(jobs), 'KWIN_GUI=1', '-o', 'build/kwin-gui/fixture.h',
        'build/kamenos.elf', 'build/rootfs.img')
    menu = (source / 'compat/kwin-gui.conf').read_text()
    menu = re.sub(r'^timeout:.*$', 'timeout: 0', menu, flags=re.MULTILINE)
    (source / 'build/clock.conf').write_text(menu.replace('Win64 GUI', 'Win64 clock'))
    run('sh', 'compat/package-probe.sh', 'build/clock.iso', 'build/clock.conf')
    image = out / 'clock.iso'
    shutil.move(source / 'build/clock.iso', image)
    return {
        'scope': 'Isolated alternate clock fixture, no Firefox and no window exercise',
        'iso_sha256': digest(image), 'clock_exe_sha256': digest(app),
        'kernel_sha256': digest(source / 'build/kamenos.elf'),
        'source_sha256': {str(p.relative_to(source)): digest(p) for p in sorted([
            *source.glob('kernel/kwin*.[chS]'), *source.glob('compat/wintime/*.[ch]'),
            *source.glob('compat/startup/kwin*.[ch]'), *source.glob('compat/dll/kwin*.[ch]')])},
        'boots': {}
    }


def boot(out, firmware, extra, manifest):
    path = out / firmware
    subprocess.run([sys.executable, '-B', str(ROOT / 'compat/tests/boot_guest.py'),
                    str(out / 'clock.iso'), str(path), '--cpu', 'qemu64',
                    '--protect', '--checker', *extra], check=True)
    b = json.loads((path / 'boot.json').read_text())
    lines = (path / 'serial.log').read_text(errors='replace').splitlines()
    markers = [line.split('] ', 1)[-1] for line in lines if 'KWIN-GUI' in line]
    if not (b['passed'] and b['checked_protocol'] and b['keyboard_verified'] and
            b['firmware'] == firmware and b['qemu_exit'] == 0 and
            b['iso_sha256'] == manifest['iso_sha256'] and
            b['serial_sha256'] == digest(path / 'serial.log') and
            markers.count('KWIN-GUI-STDOUT: KWIN-TIME-OK') == 1 and
            sum(m.startswith('KWIN-GUI: exit ') for m in markers) == 1 and
            any(re.fullmatch(r'KWIN-GUI: exit rc=0 cpl=3 code=42 vec=128 err=0 '
                             r'rip=[0-9a-f]+ cr2=0 calls=[1-9][0-9]*', m)
                for m in markers)):
        raise ValueError(f'{firmware}: no complete matching clock run: {markers}')
    manifest['boots'][firmware] = {'serial_sha256': b['serial_sha256'], 'markers': markers}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('out', type=Path, help='New directory outside the KamenOS source tree')
    parser.add_argument('--ovmf-code', type=Path)
    parser.add_argument('--ovmf-vars', type=Path)
    parser.add_argument('-j', '--jobs', type=int, default=4)
    opts = parser.parse_args()
    out = opts.out.resolve()
    if out == ROOT or ROOT in out.parents or not 1 <= opts.jobs <= 32:
        parser.error('Choose a new directory outside the source tree and 1–32 jobs')
    if bool(opts.ovmf_code) != bool(opts.ovmf_vars):
        parser.error('Supply both OVMF paths for a second boot')
    out.mkdir(mode=0o700, parents=True, exist_ok=False)
    with tempfile.TemporaryDirectory(dir=out) as work:
        manifest = prepare(Path(work), out, opts.jobs)
    boot(out, 'bios', [], manifest)
    if opts.ovmf_code:
        boot(out, 'uefi', ['--ovmf-code', str(opts.ovmf_code.resolve()),
                           '--ovmf-vars', str(opts.ovmf_vars.resolve())], manifest)
    (out / 'clock.json').write_text(json.dumps(manifest, sort_keys=True, indent=2) + '\n')
    print('Clock test passed:', ', '.join(manifest['boots']), manifest['iso_sha256'])


if __name__ == '__main__':
    main()
