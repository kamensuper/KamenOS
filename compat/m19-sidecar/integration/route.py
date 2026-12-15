#!/usr/bin/env python3
"""Replay the supplied M19 launcher independently, offline and without screenshots.

0 = source audit only, 3 = verified launcher stop (NOT a browser), 2 = blocked.
The fresh private work directory will contain signed inputs and a local ISO.
Do not upload it. The source checkout and the supplied archive are read-only.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

from preflight import ROOT, check

M18 = "e89e4440ce9688c7be26c9c03bd9350254eef8b965e228a2af790b831114369b"
ROUTE = "14a8cdf65258ca515be0b4ba604c7afbc0f01417e4863b813544ae35bd28b5a0"
KERNEL = "0ac4721aa1953f749ba54411caa8b159bb82d7e04b0c3ed95b99515bd323da5e"
STOP = "mozglue.dll: shell32.dll!SHGetKnownFolderPath"
HERE = Path(__file__).resolve().parent


def require(condition, label):
    if not condition:
        raise ValueError(label)


def digest(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def read_manifest(path, expected):
    require(not path.is_symlink() and digest(path) == expected, "wrong manifest: " + path.name)
    return json.loads(path.read_bytes())


def check_files(base, entries):
    for name, expected in entries.items():
        path = base / name
        require(path.resolve() == path and path.is_file() and digest(path) == expected,
                "missing or changed input: " + name)


def source_map(manifest):
    return {k[len("source/"):]: v for k, v in manifest["files"].items()
            if k.startswith("source/")}


def audit(route):
    base = read_manifest(ROOT / "milestones/M18/manifest.json", M18)
    newer = read_manifest(route / "manifest.json", ROUTE)
    require(base["base_inputs"] == newer["base_inputs"], "different build dependencies")
    before, after = source_map(base), source_map(newer)
    check_files(ROOT, before)
    check_files(ROOT, base["base_inputs"])
    check_files(route, newer["files"])
    same = {p for p in before if before[p] == after.get(p)}
    changed = (before.keys() & after.keys()) - same
    added = after.keys() - before.keys()
    require(not before.keys() - after.keys() and
            (len(same), len(changed), len(added)) == (718, 27, 13),
            "unexpected main-team source delta")
    print("M18 → supplied M19: 718 unchanged, 27 changed, 13 added; 601 matching dependencies.")
    print("Main-team changes, not sidecar edits:", *sorted(changed | added), sep="\n  ")


def validate(reports, iso_hash):
    """Check all four newly produced receipts; the CPU oracle runs in check.py."""
    controls = 0
    for fw in ("bios", "uefi"):
        for entropy in (True, False):
            name = fw + ("-on" if entropy else "-off")
            row = json.loads((reports / (name + ".json")).read_bytes())
            require(row["profile"] == "route" and row["firmware"] == fw and
                    row["rdrand"] is entropy and row["verified"] is True and
                    row["boot_attempted"] is True and row["keyboard_shutdown"] is True and
                    row["guest_disks"] == 0 and row["network"] is False and
                    row["iso_sha256"] == iso_hash and row["kernel_sha256"] == KERNEL,
                    "inconsistent guest identity or shutdown: " + name)
            require(row["firefox_exe"] is row["launcher_main"] is entropy and
                    row["xul_mapped"] is row["xul_executed"] is row["firefox_window"]
                    is row["local_page"] is row["friday_demo"] is False,
                    "unexpected execution stage: " + name)
            require(row["negative_controls"] == (88 if entropy else 10) and
                    row["transitions"] == (608 if entropy else None) and
                    row["blocked_op"] == ("0x242" if entropy else None) and
                    row["stop"] == (STOP if entropy else "no entropy"),
                    "different route or control count: " + name)
            if entropy:
                require(row["service_entries"] == 600 and row["verified_rx_bytes"] == 52056 and
                        row["blocked_service"] == "GetProcAddress" and
                        row["observed_cold_resolutions"] == 18 and row["child_last_error"] == 367 and
                        row["child_process_created"] is False, "unexpected policy or route: " + name)
            controls += row["negative_controls"]
    print(f"Verified BIOS + UEFI EXE stops and no-entropy controls ({controls} rejections).")
    print("608 transitions, GetProcAddress (0x242): " + STOP)
    print("firefox.exe: launcher main; xul.dll: no; Firefox window: no; local page: no.")


def run(label, argv, cwd, expected=0, quiet=False):
    print("Checking:", label, flush=True)
    status = subprocess.run(argv, cwd=cwd, stdout=subprocess.DEVNULL if quiet else None).returncode
    require(status == expected, f"{label}: exit {status}, expected {expected}")


def replay(route, release, work, jobs):
    issues = check(release)
    require(not issues, "; ".join(issues))
    require(all(p != work and p not in work.parents for p in (ROOT, route, release)),
            "choose a fresh private --work outside source, archive and release")
    work.mkdir(mode=0o700, exist_ok=False)
    staged, inputs, reports = work / "source", work / "inputs", work / "reports"
    python = [sys.executable, "-B"]
    run("pinned staging", [*python, route / "stage.py", "--base", ROOT, "--out", staged], work)
    run("signed five-image closure", [*python, "compat/firefox-acceptance/prepare.py",
          "--release", release, "--output", inputs, "--launcher-closure"], staged, quiet=True)
    run("Limine", ["make", "-s", "-C", "limine"], staged)
    run("EXE ISO", ["make", "-s", "-j" + str(jobs), "kwin-firefox-exe-iso",
          "FF_RELEASE=" + str(release), "FF_INPUTS=" + str(inputs)], staged)
    iso = staged / "build/kamenos-win64-exe.iso"
    require(digest(staged / "build/kamenos.elf") == KERNEL,
            "kernel differs from pinned M19; compare GCC, DejaVu, Pillow and binutils versions")
    before = digest(iso)
    run("offline TCG matrix", [*python, HERE.parent / "acceptance/check.py",
          "--profile", "route", "--repo", staged, "--iso", iso, "--release", release,
          "--inputs", inputs, "--entropy", "both", "--firmware", "both", "--out", reports],
        work, expected=3)
    require(before == digest(iso), "ISO changed during matrix")
    validate(reports, before)
    print("ISO SHA-256:", before)


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--route", required=True, type=Path, help="extracted M19-Launcher-Route root")
    parser.add_argument("--audit-only", action="store_true", help="check sources only; no build or guest")
    parser.add_argument("--release", type=Path)
    parser.add_argument("--work", type=Path)
    parser.add_argument("--jobs", type=int, default=3)
    args = parser.parse_args()
    if args.audit_only:
        if args.release or args.work:
            parser.error("--audit-only does not use --release or --work")
    elif not args.release or not args.work or not 1 <= args.jobs <= 32:
        parser.error("provide --release and --work, with 1 to 32 build jobs")
    try:
        route = args.route.resolve(strict=True)
        audit(route)
        if args.audit_only:
            print("Source audit only, no guest execution.")
            return 0
        replay(route, args.release.absolute(), args.work.resolve(), args.jobs)
        return 3
    except (OSError, KeyError, ValueError, TypeError) as err:
        parser.exit(2, "Route blocked: " + str(err) + "\n")


if __name__ == "__main__":
    sys.exit(main())
