#!/usr/bin/env python3
"""Replay archived serial checks and reject altered copies. Never invoke QEMU."""
import argparse
import json
from pathlib import Path
import sys
from types import SimpleNamespace

import archive
from archive import require, sha
import check
import gecko


def controls(root, route):
    record = archive.audit(root, route)
    if route:
        import route_log as oracle
    else:
        import application_log as oracle
    count = 0
    for case in record["cases"]:
        fw, rng = case["firmware"], case["rdrand"]
        folder = root / "evidence/exe" / ("exe-" + fw + ("-on" if rng else "-off"))
        proof = json.loads((folder / ("route.json" if route else "application.json")).read_bytes())
        raw = (folder / "serial.log").read_bytes()
        rows = oracle.events(proof["inputs"]["images"], rng)
        require(rows == proof["events"] and sha(raw) == proof["serial_sha256"],
                "different archived inputs")
        result = {}
        check.transcript(oracle, raw, fw, rows, result)
        require(not result, "unexpected mismatch on archived input")
        field = "refused" if rng else "reason"
        selector = ("242" if route else "3c5") if rng else "cfg-cookie"
        marker = (field + "=" + selector).encode()
        require(raw.count(marker) == 1, "wrong control boundary")
        changed = raw.replace(marker, (field + "=NO_RAW_OUTPUT").encode())
        try:
            check.transcript(oracle, changed, fw, rows, result)
        except ValueError as exc:
            diff = result["first_mismatch"]
            require(str(exc) == "unexpected EXE transcript" and
                    diff["expected"]["case"] == ("EXE.main" if rng else "EXE.stop") and
                    diff["changed_fields"] == [field] and "NO_RAW_OUTPUT" not in json.dumps(diff),
                    "unsafe or incorrect first-mismatch label")
            count += 1
        else:
            raise ValueError("altered transcript was accepted")
    return dict(archived_cases=len(record["cases"]), altered_copies_rejected=count,
                archived_kernel_sha256=record["kernel_sha256"], guest_boot=False)


def reject_launcher(args, report):
    # A host-only test address for building a filter, NOT a proposed mapping.
    # No image is modified, and this code path has no VM/boot function.
    from boot_firefox import identity
    inputs = identity.inside(args.launcher_iso, args.inputs, closure=True, scheduled=True)
    require(inputs["kernel_sha256"] == report["archived_kernel_sha256"], "wrong launcher ELF")
    opts = SimpleNamespace(iso=args.launcher_iso, inputs=args.inputs, release=args.release,
                           xul=args.release/"core/xul.dll", xul_base=0x190000000,
                           wndproc_rva=None, page=False)
    try:
        gecko.source(opts, {})
    except ValueError as exc:
        require(str(exc) == "no unique pinned XUL payload in ISO; not a Gecko build",
                "unexpected static preflight failure")
        report["launcher_rejected_as_gecko"] = True
        report["launcher_iso_sha256"] = identity.prepare.digest(args.launcher_iso)
    else:
        raise ValueError("accepted launcher-only ISO as Gecko")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, default=check.REPO)
    parser.add_argument("--route", type=Path, help="extracted M19-Launcher-Route package root")
    for arg in ("launcher-iso", "release", "inputs"):
        parser.add_argument("--" + arg, type=Path)
    args = parser.parse_args()
    optional = (args.launcher_iso, args.release, args.inputs)
    if any(optional) and not all(optional):
        parser.error("provide all or none of --launcher-iso --release --inputs")
    sys.path.insert(0, str(args.repo.resolve() / "compat/firefox-acceptance"))
    try:
        report = controls(args.route or args.repo/"milestones/M18", args.route is not None)
        if args.launcher_iso:
            reject_launcher(args, report)
        print(json.dumps(report, sort_keys=True))
    except Exception as exc:
        parser.exit(2, "Control check failed: " + check.failure(exc) + "\n")


if __name__ == "__main__":
    main()
