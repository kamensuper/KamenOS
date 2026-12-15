#!/usr/bin/env python3
"""Boot two private CPL3 runs of the callback pool, not Firefox itself.

Requires the P14 scheduler/worker bridge, GNU MinGW-w64 binutils and the
normal KamenOS GUI build dependencies. Stages only an isolated test tree.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'compat/user32'))
from lifecycle import Monitor, digest, embed, require, sources

IMPORTS = set(('CreateThreadpoolWork SubmitThreadpoolWork CloseThreadpoolWork '
               'CreateThreadpoolTimer SetThreadpoolTimer WaitForThreadpoolTimerCallbacks '
               'CloseThreadpoolTimer CreateThreadpoolWait SetThreadpoolWait CloseThreadpoolWait '
               'FreeLibraryWhenCallbackReturns RegisterWaitForSingleObject UnregisterWaitEx '
               'GetCurrentThreadId GetLastError ExitProcess CreateEventW SetEvent CloseHandle '
               'WaitForSingleObject Sleep GetModuleHandleExW GetProcessTimes').split())
TARGETS = ('cb_work', 'cb_timer', 'cb_wait', 'cb_legacy')


def compile_pe(tree, prefix):
    work = tree / 'build/kwin-pool'
    work.mkdir(parents=True, exist_ok=True)
    obj, exe = work / 'guest-symbols.exe', work / 'PoolCheck.exe'
    src = tree / 'compat/firefox/tests/pool_guest.c'
    subprocess.run([prefix + 'gcc', '-Os', '-std=c11', '-ffreestanding', '-fno-stack-protector',
                    '-fno-builtin', '-fno-strict-aliasing', '-Wall', '-Wextra', '-Werror',
                    '-mwindows', '-nostdlib', '-Wl,--image-base,0x400000,--no-insert-timestamp,-e,entry',
                    '-Wl,--nxcompat,--dynamicbase', str(src), '-o', str(obj), '-lkernel32'], check=True)
    symbols = subprocess.check_output([prefix + 'nm', '--defined-only', str(obj)], text=True)
    labels = re.findall(r'^([0-9a-fA-F]+) T (cb_\w+)$', symbols, flags=re.MULTILINE)
    values = {name: int(pc, 16) for pc, name in labels}
    require(len(labels) == len(set(values.values())) == 5 and set(values) == {*TARGETS, 'cb_reject'},
            'unexpected fixture symbols')
    subprocess.run([prefix + 'strip', '--strip-all', '-p', '-D', '-o', str(exe), str(obj)], check=True)
    # Require identical callback bytes at identical addresses after stripping.
    # The PE validator below independently checks RX entry and exact imports.
    for image in (obj, exe):
        subprocess.run([prefix + 'objcopy', '-j', '.text', '-O', 'binary',
                        str(image), str(image) + '.text'], check=True)
    require(digest(Path(str(obj) + '.text')) == digest(Path(str(exe) + '.text')),
            'stripping changed executable code')
    data = exe.read_bytes()
    embed.IMPORTS = {'KERNEL32.DLL': IMPORTS}
    embed.validate(data)
    literal = ',\n'.join(','.join('0x%02x' % b for b in data[i:i+16]) for i in range(0, len(data), 16))
    pcs = ','.join('0x%x' % values[key] for key in TARGETS)
    (work / 'fixture.h').write_text('static const u8 pool_pe[] = {\n' + literal + '\n};\n'
                                    'static const u64 pool_targets[] = {' + pcs + '};\n'
                                    'static const u64 pool_rejected = 0x%x;\n' % values['cb_reject'],
                                    encoding='ascii')
    return {'compiled_sha256': hashlib.sha256(data).hexdigest(),
            'source_sha256': digest(src), 'symbols': values, 'imports': sorted(IMPORTS)}


def iso_build(tree, out, args):
    fixture = compile_pe(tree, args.prefix)
    (out / 'fixture.json').write_text(json.dumps(fixture, indent=2) + '\n')
    conf = tree / 'build/kwin-pool/pool.conf'
    conf.write_text((tree / 'compat/threads/kwin-threads.conf').read_text().replace('Relay', 'Pool'))
    iso = tree / 'build/kwin-pool.iso'
    with (out / 'build.log').open('w') as log:
        for cmd in (['make', '-s', '-j' + str(args.jobs), '-f', 'Makefile', '-f',
                     'compat/firefox/tests/pool_guest.mk', 'KWIN_GUI=1', 'build/kamenos.elf',
                     'build/rootfs.img'],
                    ['sh', 'compat/package-probe.sh', str(iso.relative_to(tree)),
                     str(conf.relative_to(tree))]):
            subprocess.run(cmd, check=True, cwd=tree, stdout=log, stderr=subprocess.STDOUT)
    return iso


def run(iso, out, args, uefi):
    out.mkdir(parents=True, exist_ok=True)
    serial = out / 'serial.log'
    cmd = [args.qemu, '-M', 'q35', '-accel', 'tcg', '-cpu', 'qemu64', '-smp', '1',
           '-m', '384', '-boot', 'd', '-display', 'none', '-vga', 'std', '-nic', 'none',
           '-monitor', 'none', '-qmp', 'stdio', '-no-reboot', '-serial', 'file:serial.log',
           '-cdrom', str(iso)]
    if uefi:
        shutil.copyfile(args.ovmf_vars, out / 'vars.fd')
        cmd.extend(['-drive', 'if=pflash,format=raw,unit=0,readonly=on,file=' +
                    str(args.ovmf_code.resolve()).replace(',', ',,'),
                    '-drive', 'if=pflash,format=raw,unit=1,file=vars.fd'])
    p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                         stderr=subprocess.PIPE, cwd=out)
    mon = None
    try:
        mon = Monitor(p)
        deadline = time.monotonic() + 50
        while time.monotonic() < deadline:
            text = serial.read_text(errors='replace') if serial.exists() else ''
            if 'desktop: started' in text or p.poll() is not None:
                break
            time.sleep(.1)
        firmware = 'UEFI' if uefi else 'legacy BIOS'
        require('firmware: ' + firmware in text, 'unexpected guest firmware')
        require('KWIN: protections pass=2 fail=0' in text, 'memory protection regression')
        require('KWIN-POOL: summary pass=2 fail=0' in text, 'pool regression failed; see ' + str(serial))
        require(not re.search(r'panic|triple fault|fatal exception|KWIN-POOL: refused', text, re.I),
                'guest fault or rejected dispatch')
        pattern = (r'KWIN-POOL: stage=7 mask=1fff jobs=4 targets=f denied=1 ref=1 release=1 '
                   r'refs=0 drains=(\d+) drained=1 handles=0 switches=(\d+)')
        runs = re.findall(pattern, text)
        require(len(runs) == 2 and all(int(s) >= 2 for _, s in runs), 'bad scheduler evidence')
        require(text.count('KWIN-POOL: samples=5 primary-worker-primary') == 2,
                'missing same-process usage accounting proof')
        for n in (0, 1):
            require(re.search(r'KWIN-POOL: run=%d pass cpl=3 rc=0 code=42 vec=128 err=0 '
                              r'cr2=0 rip=[a-f0-9]+ calls=\d+ reclaimed=1' % n, text),
                    'missing successful fixed PE run')
        require('desktop: started' in text, 'no desktop after teardown')
        time.sleep(.4)
        mon.key('ctrl', 'alt', 't', hold=90)
        time.sleep(.5)
        mon.line('poweroff')
        require(p.wait(timeout=15) == 0, 'QEMU did not exit cleanly')
        text = serial.read_text(errors='replace')
        require('power: shutdown requested from a terminal' in text, 'terminal unavailable')
        info = {'profile': 'private Win64 pool fixture, not Firefox',
                'iso': digest(iso), 'log': digest(serial), 'firmware': firmware, 'qemu': mon.version,
                'successful_runs': 2, 'callbacks_per_run': 4, 'op_mask': '0x1fff',
                'switches': [int(s) for _, s in runs], 'drains': [int(d) for d, _ in runs],
                'terminal_shutdown': True}
        (out / 'report.json').write_text(json.dumps(info, indent=2) + '\n')
        print(json.dumps(info, indent=2))
    finally:
        if p.poll() is None:
            if mon is not None:
                mon.cmd('quit')
            else:
                p.terminate()
            p.wait(timeout=10)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', required=True, type=Path)
    parser.add_argument('--prefix', default='x86_64-w64-mingw32-')
    parser.add_argument('--qemu', default='qemu-system-x86_64')
    parser.add_argument('--jobs', default=3, type=int)
    parser.add_argument('--both', action='store_true', help='run BIOS and UEFI against one test ISO')
    parser.add_argument('--ovmf-code', type=Path)
    parser.add_argument('--ovmf-vars', type=Path)
    args = parser.parse_args()
    require(bool(args.ovmf_code) == bool(args.ovmf_vars), 'provide OVMF code and vars together')
    require(not args.both or args.ovmf_code, '--both also needs OVMF files')
    require(1 <= args.jobs <= 32, 'invalid job count')
    args.out = args.out.resolve()
    args.out.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='kwin-pool-') as name:
        tree = Path(name)
        sources(tree)
        iso = iso_build(tree, args.out, args)
        if args.both or not args.ovmf_code:
            run(iso, args.out / 'bios', args, False)
        if args.ovmf_code:
            run(iso, args.out / 'uefi', args, True)


if __name__ == '__main__':
    main()
