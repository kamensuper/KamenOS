#!/usr/bin/env python3
"""Offline preflight for an M18 EXE replay, never a browser result or a boot.

No downloads or installation. Check either prerequisites for building from
source, or an already built ISO together with its prepared five-image inputs.
Only KamenOS's pinned verifier can authenticate the signed release.
"""
import argparse
import hashlib
import importlib.util
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[3]
VERIFIER = ROOT / "compat/firefox-acceptance/prepare.py"
VERIFIER_SHA256 = "a81c3a45427ad987b330745327cff2ad4683eac5bce4cb6e682b55e11f4b2453"


def pinned_verifier():
    if VERIFIER.is_symlink() or hashlib.sha256(VERIFIER.read_bytes()).hexdigest() != VERIFIER_SHA256:
        raise ValueError("use the pinned M18 compat/firefox-acceptance/prepare.py")
    spec = importlib.util.spec_from_file_location("m18_prepare", VERIFIER)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def regular(path):
    try:
        info = path.lstat()
        return stat.S_ISREG(info.st_mode) and info.st_size > 0
    except OSError:
        return False


def check(release, iso=None, inputs=None):
    if (iso is None) != (inputs is None):
        raise ValueError("--iso and --inputs must be supplied together")
    problems = []
    verifier = pinned_verifier()
    if release is None:
        problems.append("provide --release DIR for Firefox 157.0 win64 en-US")
    elif release.is_symlink() or not release.is_dir():
        problems.append("--release must be a local, ordinary directory")
    else:
        missing = [f for f in ("KEY", "SHA512SUMS", "SHA512SUMS.asc", "installer.exe")
                   if not regular(release / f)]
        if missing:
            problems.append("release missing regular files: " + ", ".join(missing))
        elif shutil.which("gpg"):
            try:
                verifier.verify_signed(release)
                core = release / "core"
                if core.is_symlink() or core.exists():
                    verifier.authenticate(core)
            except (OSError, KeyError, ValueError, subprocess.SubprocessError) as err:
                problems.append("Mozilla release verification failed: " + type(err).__name__)

    if iso is not None:
        if not regular(iso):
            problems.append("--iso must name an existing regular image")
        try:
            verifier.verify_prepared(inputs, launcher_closure=True)
        except (OSError, KeyError, TypeError, ValueError) as err:
            problems.append("M18 five-image input verification failed: " + type(err).__name__)
    else:
        if not (shutil.which("7zz") or shutil.which("7z")):
            problems.append("missing 7zz or 7z for offline extraction")
        for tool in ("make", "gcc", "ld", "xorriso"):
            if not shutil.which(tool):
                problems.append("missing build tool: " + tool)
        try:
            from PIL import ImageFont
            for face in ("DejaVuSans", "DejaVuSansMono", "DejaVuSerif"):
                for suffix in (".ttf", "-Bold.ttf"):
                    ImageFont.truetype(face + suffix, 12)
        except (ImportError, OSError):
            problems.append("Pillow and DejaVu Sans/Mono/Serif (regular and bold) required")

    for tool in ("gpg", "qemu-system-x86_64"):
        if not shutil.which(tool):
            problems.append("missing replay tool: " + tool)
    for name in ("OVMF_CODE", "OVMF_VARS"):
        path = Path(os.getenv(name, "/usr/share/OVMF/" + name + "_4M.fd"))
        if not path.is_file() or path.stat().st_size == 0:
            problems.append("missing UEFI template: " + name)
    return problems


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--release", type=Path)
    parser.add_argument("--iso", type=Path, help="already built EXE ISO; existence only")
    parser.add_argument("--inputs", type=Path, help="prepared M18 --launcher-closure directory")
    args = parser.parse_args()
    try:
        problems = check(args.release, args.iso, args.inputs)
    except (OSError, ValueError) as error:
        parser.error(str(error))
    print("Preflight only. No ISO authentication, boot, PE execution or screenshot.")
    for problem in problems:
        print("BLOCKED: " + problem)
    if problems:
        return 2
    print("Prerequisites found; the build/boot checker must still verify the actual guest.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
