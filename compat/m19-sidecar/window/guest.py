#!/usr/bin/env python3
"""Exercise the proposed PM_QS fix in the normal KamenOS GUI lifecycle lab.

This is *not* a browser acceptance check. No real PE application files are
needed. The source checkout, original lab scripts and hash pins stay intact.
"""
import argparse
import copy
import json
import re
from pathlib import Path
import runpy
import shutil
import subprocess
import tempfile

from check import ROOT, SRC, BASE, FIXED, candidate, require, verify

# These files are byte-identical in the M18 baseline and supplied M19 source.
PINS = {
    "compat/user32/lifecycle.c": "4ea81d8e037ca7823f19152b97b103ffede907a7bb3b871701be9ef846b0dff2",
    "compat/user32/lifecycle.py": "ef9abf707af481f639dcf38fc817d733606c879e989da7426f82ae9d4c92b575",
    "compat/tests/boot_guest.py": "dab244f50290003b4e68e9dee098dc7678652ddfa6086e99fbe5d8087cb83abb",
    "compat/gui-test/embed.py": "55515a5c9b2bfed3c3a9ac5cf4fb0cba4634bb1fa49ed54e745141743143b0be",
    "compat/gui-test/fixture.c": "6a4837a56e3a39532be79d2fdd51f3e56f7f7f909d634e60ff6b6f57454eccff",
    "compat/gui-test/SHA256SUMS": "b0d835dd5f39cc4f1dbe72ce478f8b5fd7eb1c5f3c47cf454dac644303c3d2cd",
    "kernel/kwin_gui_lab.c": "ed888e2af8c8a735ad926eec97b44dcbf303ec87eadacda7b9574a9e9013f89c",
}
DIRS = ("kernel", "compat", "tools", "limine", "ports", "rootfs", "vendor")


def replace_once(path, old, new):
    text = path.read_text()
    require(text.count(old) == 1, f"Unexpected layout in {path.name}: {old}")
    path.write_text(text.replace(old, new))


def stage(root, tree, partial, control=False):
    if not partial:
        for folder in DIRS:
            shutil.copytree(root / folder, tree / folder, ignore=shutil.ignore_patterns(
                ".git", "__pycache__", ".build", "*.o", "*.iso", "*.log"))
        for rel in ("Makefile", "linker.ld", "limine.conf"):
            shutil.copy2(root / rel, tree / rel)
    for rel, digest in PINS.items():
        path = tree / rel
        if partial:
            path.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(root / rel, path)
        verify(path, digest)
    if control:
        verify(tree / SRC, BASE)
    else:
        shutil.copyfile(candidate(root, tree.parent), tree / SRC)
        verify(tree / SRC, FIXED)

    # In the traced CPL3 fixture, the original code has just posted an event
    # to its hidden HWND. Reuse its real WNDPROC and 64-bit payload assertions.
    fixture = tree / "compat/user32/lifecycle.c"
    anchor = "    CHECK(PeekMessageW(&m,msg,wake_event,wake_event,PM_NOREMOVE)"
    replace_once(fixture, anchor, """    CHECK(!PeekMessageW(&m,NULL,0,0,PM_QS_INPUT | PM_REMOVE),308);
    CHECK(!PeekMessageW(&m,msg,0,0,PM_QS_PAINT | PM_REMOVE),309);
    CHECK(!PeekMessageW(&m,NULL,0,0,PM_QS_SENDMESSAGE | PM_REMOVE),310);
    CHECK(MsgWaitForMultipleObjectsEx(0,NULL,0,QS_POSTMESSAGE,MWMO_INPUTAVAILABLE)
          == WAIT_OBJECT_0,311);
    CHECK(PeekMessageW(&m,msg,wake_event,wake_event,PM_QS_POSTMESSAGE | PM_NOREMOVE)
          && m.hwnd==msg && m.message==wake_event
          && m.wParam==0x1234567887654321ULL && m.lParam==0x2468,312);
""" + anchor)
    line = '    SAY("LIFECYCLE-MESSAGE-ONLY-OK");'
    replace_once(fixture, line, '    SAY("LIFECYCLE-PM-QS-OK");\n' + line)
    line = "        if (m.message==target) {"
    replace_once(fixture, line, line + """
            CHECK(PeekMessageW(&m,w,target,target,PM_QS_INPUT | PM_NOREMOVE)
                  && m.message==target && m.hwnd==w,313);""")
    line = "    CHECK(PeekMessageW(&m,NULL,0,0,PM_NOREMOVE) && m.message==WM_TIMER"
    replace_once(fixture, line, """    CHECK(!PeekMessageW(&m,w,WM_TIMER,WM_TIMER,PM_QS_INPUT | PM_REMOVE),314);
    CHECK(PeekMessageW(&m,w,WM_TIMER,WM_TIMER,PM_QS_POSTMESSAGE | PM_NOREMOVE)
          && m.message==WM_TIMER && m.wParam==7,315);
""" + line)

    # Keep the existing BIOS/UEFI, native input, continuation, guarded PE,
    # timeout and recovery checks. A lab desktop is not browser evidence.
    runner = tree / "compat/user32/lifecycle.py"
    replace_once(runner, "        mon.shot(out / 'desktop.png')\n", "")
    replace_once(runner, "'MESSAGE-ONLY-OK',", "'PM-QS-OK','MESSAGE-ONLY-OK',")
    replace_once(runner, "'queue_checks': [", "'queue_checks': ['pm-qs-mask',")
    require(".shot(" not in runner.read_text(), "Unexpected screen capture")
    return runpy.run_path(str(runner))


def signal_fixture(tree, cc):
    # The source release omits this lab build prerequisite. Reproduce the
    # unchanged compat/gui-test/Makefile recipe, then enforce the original pins.
    folder = tree / "compat/gui-test"
    if not (folder / "Signal.exe").exists():
        subprocess.run([cc, "-Os", "-std=c11", "-ffreestanding", "-fno-stack-protector",
                        "-fno-builtin", "-fno-strict-aliasing", "-Wall", "-Wextra", "-Werror",
                        "-mwindows", "-nostdlib", "fixture.c",
                        "-Wl,--image-base,0x400000,--no-insert-timestamp,-e,WinMainCRTStartup",
                        "-Wl,--nxcompat,--dynamicbase,--strip-all", "-o", "Signal.exe",
                        "-lgdi32", "-luser32", "-lkernel32"], cwd=folder, check=True)
    subprocess.run(["sha256sum", "--check", "SHA256SUMS"], cwd=folder, check=True)


def report(life, tree, logs, dest):
    """Retain only bounded counters and hashes, not serial logs, PEs, or firmware."""
    info = json.loads((logs / "report.json").read_text())
    serial = logs / "serial.log"
    text = serial.read_text(errors="replace")
    life["check"](text)
    require(info["log"] == life["digest"](serial), "Serial digest changed after shutdown")
    require(info["iso"] == life["digest"](tree / "build/kamenos-win64-gui.iso"),
            "ISO digest changed after shutdown")
    require(not list(logs.glob("*.png")), "Unexpected screen capture")
    exits = [list(map(int, row)) for row in
             re.findall(r"KWIN-GUI: exit rc=(\d+) cpl=(\d+) code=(\d+) ", text)]
    require(exits == [[0, 3, 42], [3, 3, 0], [0, 3, 67], [0, 3, 42]],
            "Unexpected guest exit results")
    info.update(profile="USER32 lab only; not a Firefox or Gecko run",
                kernel_sha256=life["digest"](tree / "build/kamenos.elf"),
                user32_sha256=life["digest"](tree / SRC),
                pm_qs_ok=text.count("KWIN-GUI-STDOUT: LIFECYCLE-PM-QS-OK"),
                exits_rc_cpl_code=exits, network=False, screenshot=False)
    require(info["pm_qs_ok"] == 2, "Expected two completed hidden-window checks")
    dest.mkdir()
    (dest / "report.json").write_text(json.dumps(info, indent=2, sort_keys=True) + "\n")


def stock_control(life, tree, logs, dest, config, builds):
    """The original provider must fail *only* at our first input-only probe."""
    verify(tree / SRC, BASE)
    iso = tree / "build/kamenos-win64-gui.iso"
    try:
        life["run"](iso, logs, config, builds)
    except RuntimeError as error:
        if str(error) != "guest assertion failed":
            raise
    else:
        raise RuntimeError("The baseline unexpectedly passed the regression")
    serial = logs / "serial.log"
    text = serial.read_text(errors="replace")
    exits = [list(map(int, row)) for row in
             re.findall(r"KWIN-GUI: exit rc=(\d+) cpl=(\d+) code=(\d+) ", text)]
    require(exits == [[0, 3, 308], [3, 3, 0], [0, 3, 67], [0, 3, 308]] and
            re.findall(r"LIFECYCLE-FAIL-(\d+)", text) == ["308", "308"] and
            "LIFECYCLE-PM-QS-OK" not in text and "LIFE: done" in text and
            "firmware: legacy BIOS" in text and "KWIN: protections pass=2 fail=0" in text and
            "PRIVATE-LIFECYCLE-NOT-SERIAL" not in text and
            not re.search(r"panic|triple fault|fatal exception", text, re.I),
            "Expected two clean CPL3 exits at assertion 308")
    info = dict(profile="Expected USER32 failure; not Firefox", firmware="BIOS",
                user32_sha256=BASE, iso=life["digest"](iso), log=life["digest"](serial),
                kernel_sha256=life["digest"](tree / "build/kamenos.elf"),
                fixture_c_sha256=life["digest"](tree / "compat/user32/lifecycle.c"),
                pe_sha256={p.name: life["digest"](p) for p in sorted(builds.glob("Lifecycle-*.exe"))},
                exits_rc_cpl_code=exits, expected_failure=308, terminal_shutdown=False,
                network=False, screenshot=False)
    dest.mkdir()
    (dest / "report.json").write_text(json.dumps(info, indent=2, sort_keys=True) + "\n")
    print("Expected stock BIOS failure: hidden-window assertion 308 twice.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, default=ROOT)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--compile-only", action="store_true", help="no ISO or QEMU")
    mode.add_argument("--out", type=Path, help="fresh private results directory")
    parser.add_argument("--control", action="store_true", help="require stock BIOS failure 308")
    parser.add_argument("--cc", default="x86_64-w64-mingw32-gcc")
    parser.add_argument("--qemu", default="qemu-system-x86_64")
    parser.add_argument("--jobs", default=3, type=int)
    parser.add_argument("--both", action="store_true", help="BIOS + UEFI on the same ISO")
    parser.add_argument("--ovmf-code", type=Path)
    parser.add_argument("--ovmf-vars", type=Path)
    args = parser.parse_args()
    require(1 <= args.jobs <= 32, "Unsupported job count")
    require(bool(args.ovmf_code) == bool(args.ovmf_vars), "Provide both OVMF files")
    require(not args.both or args.ovmf_code, "Provide OVMF files with --both")
    require(not args.compile_only or not args.ovmf_code, "No firmware for --compile-only")
    require(not args.control or (args.out and not args.ovmf_code), "Control needs BIOS and --out")
    root = args.source.resolve(strict=True)
    if args.out:
        out = args.out.resolve()
        require(not out.exists() and not any(out.is_relative_to(root / d) for d in DIRS),
                "Use a fresh output directory outside source directories")
        require(all((root / d).is_dir() for d in DIRS),
                "Guest run needs complete source, including verified limine/ and vendor/")
    with tempfile.TemporaryDirectory(prefix="m19-peek-") as name:
        work = Path(name)
        tree, builds = work / "tree", work / "pe"
        tree.mkdir()
        builds.mkdir()
        life = stage(root, tree, args.compile_only, args.control)
        signal_fixture(tree, args.cc)
        arrays = "".join(life["compile_pe"](builds, args.cc, mode)
                         for mode in ("normal", "WAIT_IN_CREATE", "EXIT_IN_CREATE"))
        life["gate"](tree, arrays)
        print("Lifecycle PE import/section checks and guest gate staging passed.", flush=True)
        for pe in sorted(builds.glob("Lifecycle-*.exe")):
            print(pe.name, life["digest"](pe), flush=True)
        if args.compile_only:
            print("Compile-only: no QEMU or Firefox execution.")
            return
        out.mkdir(mode=0o700, parents=True, exist_ok=False)
        with (out / "make.log").open("wb") as log:
            # The verified source archive supplies Limine C code, not a host tool.
            subprocess.run(["make", "-B", "-C", "limine", "limine"], cwd=tree,
                           stdout=log, stderr=subprocess.STDOUT, check=True)
            subprocess.run(["make", "-j" + str(args.jobs), "kwin-gui-iso"], cwd=tree,
                           stdout=log, stderr=subprocess.STDOUT, check=True)
        iso = tree / "build/kamenos-win64-gui.iso"
        bios = copy.copy(args)
        bios.ovmf_code = bios.ovmf_vars = None
        for label, config in (("bios", bios), ("uefi", args)):
            if label == "bios" and args.ovmf_code and not args.both:
                continue
            if label == "uefi" and not args.ovmf_code:
                continue
            logs = work / label
            logs.mkdir()
            if args.control:
                stock_control(life, tree, logs, out / label, config, builds)
                return
            life["run"](iso, logs, config, builds)
            report(life, tree, logs, out / label)
        verify(root / SRC, BASE)
        print("USER32 guest test passed. No Firefox or Gecko execution.")


if __name__ == "__main__":
    main()
