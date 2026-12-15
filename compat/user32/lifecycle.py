#!/usr/bin/env python3
"""Build a disposable lab, run four ordinary GUI EXEs in one offline QEMU.

No prebuilt EXE is taken as input. The source checkout is not modified.
The test gate is generated only in the temporary copy. It reuses the GUI
lab's checked loader and service dispatcher for each of the four cases.
"""
from pathlib import Path
import argparse
import copy
import json
import re
import shutil
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
SOURCE_DIRS = ('kernel', 'tools', 'compat', 'ports', 'rootfs', 'limine', 'vendor')
sys.path.insert(0, str(ROOT / 'compat/gui-test'))
sys.path.insert(0, str(ROOT / 'compat/tests'))
from boot_guest import Monitor, digest
import embed

def require(test, reason):
    if not test:
        raise RuntimeError(reason)


def sources(clone):
    for name in SOURCE_DIRS:
        shutil.copytree(ROOT / name, clone / name, ignore=shutil.ignore_patterns(
            '.git', '__pycache__', '.build', '*.o', '*.iso', '*.log'))
    for name in ('Makefile', 'linker.ld', 'limine.conf'):
        shutil.copy2(ROOT / name, clone / name)


# Build import libraries only, never replacement DLLs or executable stubs.
# These names match the signed ordinary WinRT imports and delayed COM APIs.
WINRT = {'api-ms-win-core-winrt-string-l1-1-0.dll': ('WindowsCreateStringReference',),
         'api-ms-win-core-winrt-l1-1-0.dll': ('RoGetActivationFactory',),
         'ole32.dll': ('CoInitializeEx','CoUninitialize','CoInitialize')}


def import_libraries(out, cc):
    lib = []
    dlltool = subprocess.check_output([cc, '-print-prog-name=dlltool'], text=True).strip()
    if not shutil.which(dlltool):
        dlltool = 'x86_64-w64-mingw32-dlltool'
    with tempfile.TemporaryDirectory(prefix='winrt-def-', dir=out) as name:
        work = Path(name)
        for dll, names in WINRT.items():
            src = work / (dll + '.def')
            src.write_text('LIBRARY ' + dll + '\nEXPORTS\n' + '\n'.join(names) + '\n', encoding='ascii')
            archive = out / (dll + '.a')
            subprocess.run([dlltool, '--deterministic-libraries', '-m', 'i386:x86-64',
                            '-d', str(src), '-l', str(archive)], cwd=work, check=True)
            lib.append(str(archive))
    return lib


def compile_pe(out, cc, mode):
    exe = out / ('Lifecycle-' + mode + '.exe')
    flags = ['-Os', '-std=c11', '-ffreestanding', '-fno-stack-protector', '-fno-builtin',
             '-fno-strict-aliasing', '-Wall', '-Wextra', '-Werror', '-mwindows', '-nostdlib',
             '-Wl,--image-base,0x400000,--no-insert-timestamp,-e,WinMainCRTStartup',
             '-Wl,--nxcompat,--dynamicbase,--strip-all']
    if mode != 'normal':
        flags.append('-D' + mode)
    libs = import_libraries(out, cc) if mode == 'normal' else []
    subprocess.run([cc, *flags, str(HERE / 'lifecycle.c'), '-o', str(exe), *libs,
                    '-lgdi32', '-luser32', '-lkernel32'], check=True)
    data = exe.read_bytes()
    # The allowed imports are case-specific. Do not silently extend the test
    # to another DLL or accept a custom diagnostic import.
    user = set(('BeginPaint CreateWindowExW DefWindowProcW DestroyWindow EndPaint '
                'FillRect GetClientRect GetDC GetWindowLongPtrW IsWindow RegisterClassExW '
                'SendMessageW SetWindowLongPtrW ShowWindow SetPropW GetPropW RemovePropW').split())
    gdi = {'CreateSolidBrush', 'DeleteObject'}
    if mode != 'EXIT_IN_CREATE':
        user.add('GetMessageW')
    if mode == 'normal':
        user.update(('DispatchMessageW InvalidateRect KillTimer PostQuitMessage ReleaseDC '
                     'SetTimer UnregisterClassW UpdateWindow RegisterWindowMessageW '
                     'SetRect SetRectEmpty CopyRect IsRectEmpty PtInRect OffsetRect InflateRect '
                     'IntersectRect UnionRect EqualRect GetSystemMetrics GetDoubleClickTime '
                     'SystemParametersInfoW SystemParametersInfoA MonitorFromPoint MonitorFromRect '
                     'MonitorFromWindow GetMonitorInfoW GetMonitorInfoA EnumDisplayMonitors '
                     'EnumDisplayDevicesW EnumDisplaySettingsW EnumDisplaySettingsExW '
                     'GetInputState GetQueueStatus WaitMessage MsgWaitForMultipleObjects '
                     'MsgWaitForMultipleObjectsEx PostMessageW PeekMessageW').split())
        user.update(('GetProcessWindowStation GetThreadDesktop GetUserObjectInformationW '
                     'GetClassInfoW GetClassWord GetClassLongPtrW RegisterClassW '
                     'IsWindowVisible FindWindowExW FindWindowW').split())
        gdi.add('GetPixel')
    embed.IMPORTS = {'USER32.DLL': user, 'GDI32.DLL': gdi,
                     'KERNEL32.DLL': {'WriteFile', 'ExitProcess', 'GetStdHandle'}}
    if mode == 'normal':
        embed.IMPORTS.update({dll.upper(): set(names) for dll,names in WINRT.items()})
        embed.IMPORTS['KERNEL32.DLL'].update({'GetTickCount64','GetCurrentThreadId','GetLastError','SetLastError',
                                               'GetUserDefaultLCID','GetUserDefaultLangID','GetUserDefaultLocaleName',
                                               'GetLocaleInfoEx','GetCPInfo','EnumSystemLocalesEx',
                                               'GetStringTypeW','LCMapStringEx','CompareStringEx',
                                               'FormatMessageA','GetProcessHeap','HeapFree',
                                               'GetLogicalProcessorInformationEx','SetThreadAffinityMask','GetCurrentThread',
                                               'GetCurrentProcess','GetSystemTimeAsFileTime','GetProcessTimes',
                                               'IsDebuggerPresent','OutputDebugStringA'})
    embed.validate(data)
    literal = ',\n'.join(','.join('0x%02x' % b for b in data[i:i+16])
                         for i in range(0, len(data), 16))
    return 'static const u8 life_' + mode + '[] = {\n' + literal + '\n};\n'


def gate(clone, arrays):
    path = clone / 'kernel/kwin_gui_lab.c'
    source = path.read_text()
    for feature in ('kwu_map_callbacks(', 'kwu_complete(', 'kwu_arm('):
        require(feature in source, 'GUI lab missing callback integration: ' + feature)
    # These replacements fail if the reference gate changes. Never try to
    # infer an unfamiliar build layout or patch the user's original files.
    def once(old, new):
        nonlocal source
        require(source.count(old) == 1, 'unexpected GUI gate layout: ' + old)
        source = source.replace(old, new)
    once('#include "kwin-gui/fixture.h"', '#include "kwin-gui/fixture.h"\n#include "kwu_lifecycle.h"')
    once('.tick_limit = 120 * 250,', '.tick_limit = kwu_budget,')
    once('    kwu_stats(s.vm, &counts);', '''    kwu_stats(s.vm, &counts);
    klog("LIFE: pending=%u peak=%u cancelled=%u", counts.depth, counts.peak_depth, counts.cancelled);''')
    instruction = '    run_gui_fixture(kwin_gui_pe, sizeof kwin_gui_pe, "C:\\\\KamenOS\\\\Signal.exe", false);'
    # M9's fixture accepts optional read-only RAM and the mapping profile.
    # Require the exact trusted gate signature; no fallback rewrite.
    original = instruction.replace('false);', 'false, NULL, false);')
    require(source.count(original) == 1, 'unexpected Signal launcher')
    series = r'''    klog("LIFE: first");
    kwu_budget = 2500;
    run_gui_fixture(life_normal, sizeof life_normal, "C:\\KamenOS\\Lifecycle.exe", false);
    klog("LIFE: timeout");
    kwu_budget = 250;
    run_gui_fixture(life_WAIT_IN_CREATE, sizeof life_WAIT_IN_CREATE, "C:\\KamenOS\\Lifecycle.exe", false);
    klog("LIFE: early-exit");
    kwu_budget = 2500;
    run_gui_fixture(life_EXIT_IN_CREATE, sizeof life_EXIT_IN_CREATE, "C:\\KamenOS\\Lifecycle.exe", false);
    klog("LIFE: repeat");
    run_gui_fixture(life_normal, sizeof life_normal, "C:\\KamenOS\\Lifecycle.exe", false);
    klog("LIFE: done");'''
    once(original,series.replace('false);','false, NULL, false);'))
    arrays = 'static u32 kwu_budget = 2500;\n' + arrays
    path.write_text(source)
    (clone / 'kernel/kwu_lifecycle.h').write_text(arrays)


def check(serial):
    expected = [('first', 'timeout', 0, 42, (0, 3, 2)),
                ('timeout', 'early-exit', 3, 0, (1, 1, 0)),
                ('early-exit', 'repeat', 0, 67, (1, 1, 0)),
                ('repeat', 'done', 0, 42, (0, 3, 2))]
    require('LIFECYCLE-FAIL-' not in serial, 'guest assertion failed')
    require('PRIVATE-LIFECYCLE-NOT-SERIAL' not in serial, 'private debug text leaked')
    require('KWIN: protections pass=2 fail=0' in serial, 'M1 memory checks missing')
    require(not re.search(r'panic|triple fault|fatal exception', serial, re.I), 'guest fault')
    for start, end, status, code, stat in expected:
        chunk = serial.partition('LIFE: ' + start)[2].partition('LIFE: ' + end)[0]
        require('KWIN-GUI: exit rc=%d cpl=3 code=%d ' % (status, code) in chunk,
                'wrong exit from ' + start)
        require('LIFE: pending=%d peak=%d cancelled=%d' % stat in chunk,
                'incorrect continuation depth during ' + start)
        require('rejected=0 dropped=0' in chunk, 'API rejected or event dropped during ' + start)
        if code == 42:
            events = re.search(r'KWIN-GUI: counts .*input=(\d+)', chunk)
            require(events and int(events.group(1)) >= 4, 'native down/up input not observed')
            names = ('USEROBJECTS-OK','NLS-OK','COLLATION-OK','WINRT-OK','FORMAT-OK','TOPOLOGY-OK','DIAGNOSTICS-OK','MESSAGE-ONLY-OK','CANCEL-OK', 'SELF-TEARDOWN-OK', 'NEST-3-OK', 'DISPLAY-OK', 'SYNC-PAINT-OK',
                     'WAIT-MOUSE', 'WAIT-KEY', 'INPUT-OK', 'QUEUE-OK',
                     'TIMER-CLIP-OK', 'PROCESS-TIMES-OK', 'UNREGISTER-OK')
        else:
            names = ('WAIT-IN-CREATE',) if status == 3 else ('EXIT-IN-CREATE',)
        require([line.strip() for line in re.findall(r'KWIN-GUI-STDOUT: LIFECYCLE-([^\r\n]+)', chunk)]
                == list(names), 'unexpected guest trace in ' + start)


def run(iso, out, args, builds):
    serial = out / 'serial.log'
    cmd = [args.qemu, '-M', 'q35', '-accel', 'tcg', '-cpu', 'qemu64', '-smp', '1',
           '-m', '384', '-boot', 'd', '-display', 'none', '-vga', 'std', '-nic', 'none',
           '-monitor', 'none', '-qmp', 'stdio', '-no-reboot', '-serial', 'file:serial.log',
           '-cdrom', str(iso)]
    if args.ovmf_code:
        shutil.copyfile(args.ovmf_vars, out / 'vars.fd')
        cmd.extend(['-drive', 'if=pflash,format=raw,unit=0,readonly=on,file=' +
                    str(args.ovmf_code.resolve()).replace(',', ',,'),
                    '-drive', 'if=pflash,format=raw,unit=1,file=vars.fd'])
    p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                         stderr=subprocess.PIPE, cwd=out)
    mon = None
    try:
        mon = Monitor(p)
        clicks = keys = 0
        deadline = time.monotonic() + 50
        while time.monotonic() < deadline:
            text = serial.read_text(errors='replace') if serial.exists() else ''
            # Send normal PS/2 input only after the actual guest is ready.
            # The stock desktop starts at screen center, inside the client.
            if text.count('LIFECYCLE-WAIT-MOUSE') > clicks:
                clicks += 1
                for down in (True, False):
                    mon.cmd('input-send-event',
                            events=[dict(type='btn',data=dict(button='left',down=down))])
                    time.sleep(.10)
            if text.count('LIFECYCLE-WAIT-KEY') > keys:
                keys += 1
                mon.key('spc', hold=65)
            if 'LIFE: done' in text or p.poll() is not None:
                break
            time.sleep(.1)
        require('LIFE: done' in text, 'KamenOS did not finish callbacks')
        check(text)
        require((clicks,keys) == (2,2), 'input handshake incomplete')
        expected = 'UEFI' if args.ovmf_code else 'legacy BIOS'
        require('firmware: ' + expected in text, 'unexpected guest firmware')
        time.sleep(.35)
        mon.shot(out / 'desktop.png')
        mon.key('ctrl', 'alt', 't', hold=90)
        time.sleep(.5)
        mon.line('poweroff')
        require(p.wait(timeout=15) == 0, 'QEMU did not exit cleanly')
        text = serial.read_text(errors='replace')
        require('power: shutdown requested from a terminal' in text, 'terminal unavailable')
        info = {'iso': digest(iso), 'log': digest(serial), 'ram_mib': 384,
                'fixture_c_sha256': digest(HERE / 'lifecycle.c'),
                'firmware': 'UEFI' if args.ovmf_code else 'BIOS', 'qemu': mon.version,
                'cases': ['normal', 'timeout', 'early-exit', 'repeat'],
                'terminal_shutdown': True, 'peak_synchronous_callbacks': 3,
                'queue_checks': ['12ms-timeout', 'queue-status', 'old-vs-available',
                                 'nonremoving-peek', 'timer-wake', 'ps2-key', 'ps2-mouse'],
                'locale_checks': ['en-US','LCID','LANGID','numeric-LCTYPE','UTF-8','ANSI','guarded-nested-locale-callback'],
                'desktop_checks': ['borrowed-station','thread-desktop','probe-then-copy',
                                   'hidden-class','message-only','post-wake-dispatch','destroy-purge'],
                'display_checks': ['single-screen', 'actual-work-area', 'monitor-reentry',
                                   'device-mode', 'rect-alias', 'properties-at-ncdestroy'],
                'pe_sha256': {f.name: digest(f) for f in sorted(builds.glob('Lifecycle-*.exe'))}}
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
    parser.add_argument('--cc', default='x86_64-w64-mingw32-gcc')
    parser.add_argument('--qemu', default='qemu-system-x86_64')
    parser.add_argument('--jobs', default=3, type=int)
    parser.add_argument('--both', action='store_true', help='run BIOS and UEFI against one test ISO')
    parser.add_argument('--ovmf-code', type=Path)
    parser.add_argument('--ovmf-vars', type=Path)
    args = parser.parse_args()
    require(bool(args.ovmf_code) == bool(args.ovmf_vars), 'provide both OVMF files')
    require(not args.both or args.ovmf_code, 'provide the OVMF files with --both')
    require(1 <= args.jobs <= 32, 'unsupported job count')
    out = args.out.resolve()
    for name in SOURCE_DIRS:
        require(not out.is_relative_to(ROOT / name), 'choose an output outside source directories')
    out.mkdir(parents=True, exist_ok=False)
    with tempfile.TemporaryDirectory(prefix='kwu-lab-', dir=out) as name:
        clone = Path(name)
        sources(clone)
        arrays = ''.join(compile_pe(out, args.cc, m)
                         for m in ['normal', 'WAIT_IN_CREATE', 'EXIT_IN_CREATE'])
        gate(clone, arrays)
        with (out / 'make.log').open('wb') as log:
            subprocess.run(['make', '-j' + str(args.jobs), 'kwin-gui-iso'], cwd=clone,
                           stdout=log, stderr=subprocess.STDOUT, check=True)
        iso = clone / 'build/kamenos-win64-gui.iso'
        if args.both:
            bios = copy.copy(args)
            bios.ovmf_code = bios.ovmf_vars = None
            for name, cfg in [('bios', bios), ('uefi', args)]:
                (out / name).mkdir()
                run(iso, out / name, cfg, out)
        else:
            run(iso, out, args, out)

if __name__ == '__main__':
    main()
