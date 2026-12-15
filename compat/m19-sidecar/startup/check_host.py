#!/usr/bin/env python3
"""Replay the private M19 startup provider checks, not a guest execution."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile

import probe
import signed_path

HERE = Path(__file__).resolve().parent
COMMON = ["kernel/kwin_pe.c", "kernel/kwin_vm.c", "compat/dll/kwin_link.c",
          "compat/dll/kwin_dll.c", "compat/dll/kwin_dll_vm.c"]
LATE = ["compat/firefox/" + name + ".c" for name in (
    "kwin_crtstrings", "kwin_ff_late", "kwin_ff_folders", "kwin_ff_handles",
    "kwin_ff_identity", "kwin_ff_scratch_core", "kwin_ff_token", "kwin_ff_registry",
)] + [
    "compat/profile/kwin_profile.c", "compat/delay/kwin_delay.c",
    "kernel/kwin_userobjects.c", "kernel/kwin_winrt.c", "kernel/kwin_invoke.c",
    "kernel/kwin_process.c", "kernel/kwin_memory.c", "vendor/bearssl/src/hash/sha2small.c",
    "vendor/bearssl/src/codec/dec32be.c", "vendor/bearssl/src/codec/enc32be.c",
]


def check_stage(bundle, repo):
    manifest = json.loads(probe.checked((bundle / "manifest.json").read_bytes(),
                                        probe.M19_MANIFEST, "M19 manifest"))
    for group, prefix in (("files", "source/"), ("base_inputs", "")):
        for path, digest in manifest[group].items():
            if path.startswith(prefix):
                staged = repo / path[len(prefix):]
                probe.require(not staged.is_symlink() and staged.is_file(), "not staged: " + path)
                probe.checked(staged.read_bytes(), digest, path)


def verify(args):
    probe.archive(args.m19)
    check_stage(args.m19, args.repo)
    signed_path.audit(args.release, args.inputs)
    print("M19 signed input, source and archived route checks passed. Host tests only.", flush=True)
    flags = ["cc", "-std=gnu11", "-O1", "-Wall", "-Wextra", "-Werror", "-I.", "-Ikernel",
             "-Ivendor/bearssl/inc", "-Ivendor/bearssl/src", "-DKWIN_VM_HOST_TEST",
             "-fno-pie", "-no-pie", "-ffunction-sections", "-fdata-sections", "-Wl,--gc-sections",
             "-fsanitize=undefined", "-fno-sanitize-recover=all"]
    with tempfile.TemporaryDirectory(prefix="m19-startup-") as directory:
        for name, sources, params in [("load_flags", COMMON, []),
                                      ("requery", COMMON + LATE, [args.inputs.resolve()])]:
            target = Path(directory).resolve() / name
            subprocess.run([*flags, HERE / (name + ".c"), *sources, "-o", target],
                           cwd=args.repo, check=True)
            subprocess.run([target, *params], cwd=directory, check=True)


if __name__ == "__main__":
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("m19", "repo", "release", "inputs"):
        parser.add_argument("--" + option, type=Path, required=True)
    try:
        verify(parser.parse_args())
    except subprocess.SubprocessError:
        parser.exit(2, "signature, compiler or host provider check failed\n")
    except (OSError, KeyError, ValueError, TypeError) as error:
        parser.exit(2, "startup checks stopped: " + str(error) + "\n")
