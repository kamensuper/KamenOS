#!/usr/bin/env python3
"""Verify the M18 PeekMessageW regression and proposal in a temporary directory."""
import argparse
import hashlib
import os
from pathlib import Path
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SRC = Path("kernel/win_user32.c")
BASE = "bffb479633a195bc2ce1510440b6699f2b7ddb26921c9834658756a819e81218"
FIXED = "274fa5ad4b17592e5fdcb2733ee5a36ca9e185f76b45133405c96c68ef4c1d5f"
LOST = "M18 LOST WAKE: PM_QS_INPUT | PM_REMOVE consumed the posted HWND_MESSAGE event"


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def verify(path, expected):
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    require(digest == expected, f"{path.name}: expected {expected}, found {digest}")


def candidate(root, out):
    verify(root / SRC, BASE)
    target = out / SRC.name
    subprocess.run(["patch", "--silent", "--batch", "--forward", "--fuzz=0",
                    "-o", str(target), str(root / SRC)], cwd=out, check=True,
                   input=(HERE / "peek-message.patch").read_bytes())
    verify(target, FIXED)
    return target


def check(root):
    verify(root / "compat/user32/test_user32.c",
           "fb3801cc6d51b3eaf2bfb24923a0e873ed156d71a7138326744d20e17d881e07")
    cc = os.environ.get("CC", "cc")
    with tempfile.TemporaryDirectory(prefix="m19-window-") as name:
        work = Path(name)
        proposed = candidate(root, work)
        # Also enforce the freestanding x64 kernel compile contract, separately
        # from the userspace simulator's KWIN_VM_HOST_TEST configuration.
        subprocess.run([cc, "-Ikernel", "-std=gnu11", "-O2", "-ffreestanding",
                        "-fno-stack-protector", "-fno-stack-check", "-fno-pic", "-fno-pie",
                        "-m64", "-march=x86-64", "-mno-80387", "-mno-mmx", "-mno-sse",
                        "-mno-sse2", "-mno-red-zone", "-mcmodel=kernel",
                        "-fno-strict-aliasing", "-fno-tree-loop-distribute-patterns",
                        "-fno-asynchronous-unwind-tables", "-Wall", "-Wextra", "-Werror",
                        "-c", str(proposed), "-o", str(work / "kwu.o")],
                       cwd=root, check=True)
        print(f"Freestanding USER32 compile PASS; candidate sha256={FIXED}", flush=True)

        def build(src, flags):
            exe = work / "test"
            subprocess.run([cc, "-Ikernel", "-Icompat/user32", "-DKWIN_VM_HOST_TEST",
                            "-std=c11", "-Wall", "-Wextra", "-Werror", *flags,
                            str(HERE / "test_peek.c"), str(src), "kernel/win_user32_bridge.S",
                            "kernel/kwin_vm.c", "-o", str(exe)], cwd=root, check=True)
            return str(exe)

        original = build(root / SRC, ["-O2"])
        print("Control: M18 without the proposed patch", flush=True)
        subprocess.run([original, "--m18-suite"], cwd=work, check=True)
        bad = subprocess.run([original], cwd=work, stdout=subprocess.PIPE, text=True)
        require(bad.returncode == 19 and bad.stdout.strip() == LOST,
                f"Expected exactly the lost-wake signature, got {bad.returncode} {bad.stdout!r}")
        print(f"Expected negative (exit 19): {LOST}", flush=True)
        env = dict(os.environ, ASAN_OPTIONS="detect_leaks=0:abort_on_error=1",
                   UBSAN_OPTIONS="halt_on_error=1")
        for label, flags in [
                ("optimized", ["-O2"]),
                ("ASan+UBSan", ["-O1", "-g", "-fsanitize=address,undefined",
                                "-fno-sanitize-recover=all", "-fno-omit-frame-pointer",
                                "-fno-pie", "-no-pie"])]:
            fixed = build(proposed, flags)
            print("Candidate: " + label, flush=True)
            for args in (["--m18-suite"], []):
                subprocess.run([fixed, *args], cwd=work, env=env, check=True)
        verify(root / SRC, BASE)
        print("Host-only checks complete. No guest or Firefox execution.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, default=ROOT,
                        help="read-only KamenOS source; defaults to this checkout")
    check(parser.parse_args().source.resolve(strict=True))
