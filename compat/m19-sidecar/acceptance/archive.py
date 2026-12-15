#!/usr/bin/env python3
"""Check M18 or the supplied M19 route archive, never claim a fresh boot or trace replay."""
import argparse
import hashlib
import json
from pathlib import Path
import sys

BASE = "a27f3a930d1dd6ef671d34c9a9d37f27dd81d4bb"
M18 = Path(__file__).resolve().parents[3] / "milestones/M18"
ROUTE = "14a8cdf65258ca515be0b4ba604c7afbc0f01417e4863b813544ae35bd28b5a0"
MANIFEST = "e89e4440ce9688c7be26c9c03bd9350254eef8b965e228a2af790b831114369b"


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def summarize(fw, rng, iso, kernel, boot_raw, proof_raw, serial, route=False):
    b, p = json.loads(boot_raw), json.loads(proof_raw)
    t = p["trace"]
    require(fw == b["firmware"] == p["firmware"] and
            b["cpu"] == "max,la57=off,+nx," + ("+" if rng else "-") + "rdrand" and
            b["passed"] and b["checked_protocol"] and b["protections"] and
            b["keyboard_verified"] and p["clean_terminal_shutdown"] and
            not b["network"] and b["guest_disks"] == b["qemu_exit"] == 0,
            "boot settings or shutdown mismatch")
    require(iso == b["iso_sha256"] == p["iso_sha256"] and
            kernel == p["kernel_sha256"] == p["inputs"]["kernel_sha256"] and
            p["boot_sha256"] == sha(boot_raw) and
            b["serial_sha256"] == p["serial_sha256"] == sha(serial),
            "different image, boot or serial evidence")
    require(rng is p["firefox_exe"] is p["application_main"] is t["firefox_exe"] and
            not any((p["xul"], p["browser_window"], p["firefox_running"])) and
            set(p["inputs"]["images"]) == {"firefox.exe", "mozglue.dll", "msvcp140.dll",
                                         "vcruntime140.dll", "vcruntime140_1.dll"},
            "unexpected launcher stage or module list")
    stop = b"blocked" if rng else b"cfg-cookie"
    require(serial.count(b"KWIN-EXE: STOP stage=runtime-exe reason=" + stop +
                         b" complete=0 browser=0 published=0 reclaimed=1") == 1,
            "missing isolated startup stop")
    if rng:
        require(t["application_main"] and t["application"]["target"] == "0x140020e40" and
                t["cpl"] == 3 and t["primary_teb"] and t["same_address_space"] and
                t["nx_enabled"] and len(t["executable_tls"]) == 2 and
                not t["entry_returned"], "unexpected launcher CPU summary")
        if route:
            policy = t["policy"]
            require(policy["child_process_requested"] and not policy["child_process_created"] and
                    not p["child_process_created"] and policy["last_error"] == 367 and
                    t["transitions"] == 608 and t["service_entries"] == 600 and
                    t["blocked_service"] == "GetProcAddress" and t["blocked_op"] == "0x242" and
                    t["blocked_request"] == "mozglue.dll: shell32.dll!SHGetKnownFolderPath" and
                    not t["shell_requery_returned"], "unexpected M19 launcher route")
        else:
            require(t["blocked_service"] == "IsWow64Process" and t["blocked_op"] == "0x3c5" and
                    t["transitions"] == 237, "unexpected M18 CPU summary")
    else:
        require(not t["signed_calls"], "PE execution with entropy off")
    return dict(firmware=fw, rdrand=rng, firefox_exe=rng, launcher_main=rng,
                xul_mapped=False, xul_executed=False, firefox_window=False,
                local_page=False, transitions=t.get("transitions"), blocked_op=t.get("blocked_op"),
                blocked_request=t.get("blocked_request", t.get("blocked_service")), stop=p["stage"], recorded_negative_controls=len(p["rejected"]))


def audit(root=M18, route=False):
    def checked(name, digest):
        path = root / name
        require(not path.is_symlink() and path.is_file(), "missing/link: " + name)
        data = path.read_bytes()
        require(sha(data) == digest, "digest mismatch: " + name)
        return data

    files = json.loads(checked("manifest.json", ROUTE if route else MANIFEST))["files"]

    def exe(name):
        key = "evidence/exe/" + name
        return checked(key, files[key])

    iso, kernel = [line.split()[0] for line in exe("build.sha256").decode().splitlines()]
    proof = "route.json" if route else "application.json"
    cases = []
    for fw in ("bios", "uefi"):
        for rng in (True, False):
            path = "exe-" + fw + ("-on/" if rng else "-off/")
            cases.append(summarize(fw, rng, iso, kernel, exe(path + "boot.json"),
                                   exe(path + proof), exe(path + "serial.log"), route))
    return dict(kind="M19 route archived summaries only" if route else "M18 archived summaries only",
                baseline=None if route else BASE, manifest_sha256=ROUTE if route else MANIFEST,
                live_boot=False,
                raw_cpu_trace_replayed=False, iso_sha256=iso, kernel_sha256=kernel,
                cases=cases, friday_demo=False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--route", type=Path, help="extracted M19-Launcher-Route package root")
    args = parser.parse_args()
    try:
        print(json.dumps(audit(args.route or M18, route=args.route is not None), indent=2))
    except (OSError, KeyError, TypeError, ValueError) as error:
        print("Archive check failed:", error, file=sys.stderr)
        sys.exit(2)
