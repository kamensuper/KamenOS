#!/usr/bin/env python3
"""Offline host matrix: both detached proposals in one KamenOS VM harness.

No checkout files are changed. This does not start QEMU or run a Windows PE.
"""
import argparse
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

from route import (HERE, M18, ROOT, ROUTE, audit, check_files, digest,
                   read_manifest, require, source_map)

CANDIDATES = (
    ("win_user32.c", "window/peek-message.patch",
     "8d505f44869e3e3a472cd2a802c3deda9ff27b734163d57850d6b943e14b7fff",
     "274fa5ad4b17592e5fdcb2733ee5a36ca9e185f76b45133405c96c68ef4c1d5f"),
    ("win_gdi.c", "render/rastercaps.diff",
     "b4b6fd87d632d9441c773a9fc327eded8d0bcaf9965703cff388c8ba5d61228b",
     "8655b911112f6d2deddf49b6b9d62ac5d41b547b1df2b69ba1961438cb84d3e1"),
)


def matrix(label, origin, manifest):
    sources = source_map(manifest)
    inputs = dict(sources, **manifest["base_inputs"])
    with tempfile.TemporaryDirectory(prefix="m19-joint-") as name:
        work = Path(name).resolve(strict=True)
        for rel in inputs:
            path = work / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile((origin if rel in sources else ROOT) / rel, path)
        check_files(work, inputs)
        side = work / "compat/m19-sidecar/integration"
        side.mkdir(parents=True)
        for rel in ("joint.c", "joint.mk"):
            shutil.copyfile(HERE / rel, side / rel)
        for source, patch, before, after in CANDIDATES:
            diff = HERE.parent / patch
            require(not diff.is_symlink() and digest(diff) == before, "different patch: " + patch)
            target = side / source
            subprocess.run(["patch", "--silent", "--batch", "--forward", "--fuzz=0",
                            "-o", target, work / "kernel" / source],
                           input=diff.read_bytes(), cwd=side, check=True)
            require(digest(target) == after, "unexpected candidate: " + source)
        for kind in ("opt", "san"):
            print(f"{label} {kind}: stock, USER32 only, GDI only, both", flush=True)
            subprocess.run(["make", "-s", "-C", "compat/gdi", "-f",
                            "../m19-sidecar/integration/joint.mk", "joint", "KIND=" + kind],
                           cwd=work, check=True)
        check_files(work, inputs)
    check_files(origin, sources)
    check_files(ROOT, manifest["base_inputs"])


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--route", type=Path, required=True, help="M19-Launcher-Route archive root")
    args = parser.parse_args()
    try:
        bundle = args.route.resolve(strict=True)
        audit(bundle)
        matrix("M18", ROOT, read_manifest(ROOT / "milestones/M18/manifest.json", M18))
        matrix("M19", bundle / "source", read_manifest(bundle / "manifest.json", ROUTE))
        print("16 host variants checked; no guest, browser or page.")
    except (OSError, KeyError, TypeError, ValueError, subprocess.SubprocessError) as err:
        parser.exit(2, "Joint host check failed: " + str(err) + "\n")


if __name__ == "__main__":
    main()
