#!/usr/bin/env python3
"""Check archived startup boundaries or replay an existing M18 case. Never boots a VM."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[3]
ARCHIVE = ROOT / "milestones/M18/evidence/exe"
GATE = ROOT / "compat/firefox-acceptance/boot_application.py"
# M18 a27f3a930d1dd6ef671d34c9a9d37f27dd81d4bb, milestones/M18/manifest.json
REPORT = {
    "bios": "5c404cc834d130f765a6465e77858a73165c39d4a39bccbcc746c8148b89b56c",
    "uefi": "b56cebfb6bd2aad3e01abe8d467397e8d167f62ab19175d9ef28203591096b16",
}
# Supplied M19-Launcher-Route bundle, NOT the unshared later branch.
M19_MANIFEST = "14a8cdf65258ca515be0b4ba604c7afbc0f01417e4863b813544ae35bd28b5a0"
M19_SOURCES = (
    "compat/firefox/launcher.c", "kernel/kwin_vm.h", "kernel/kwin_vm.c",
    "compat/firefox/kwin_ff_late.c", "compat/firefox/kwin_ff_exe.c",
    "compat/firefox/kwin_ff_live.c", "compat/firefox/kwin_crtio.c", "compat/dll/kwin_dll_vm.c",
)
CLOSURE = {"firefox.exe", "mozglue.dll", "msvcp140.dll", "vcruntime140.dll", "vcruntime140_1.dll"}
FOLDER = "SHGetKnownFolderPath"
REQUEST = "mozglue.dll: shell32.dll!" + FOLDER


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def checked(data, digest, name):
    require(hashlib.sha256(data).hexdigest() == digest, "changed " + name)
    return data


def summarize(report, boot, fw, *, route=False):
    require(report["firmware"] == boot["firmware"] == fw and
            report["iso_sha256"] == boot["iso_sha256"] and
            report["serial_sha256"] == boot["serial_sha256"] and
            boot["cpu"] == "max,la57=off,+nx,+rdrand" and
            boot["network"] is False and boot["guest_disks"] == 0 and
            boot["protections"] is True and boot["passed"] is True,
            "wrong boot identity, isolation or controls")
    trace = report["trace"]
    app = trace["application"]
    require(report["firefox_exe"] is True and trace["application_main"] is True and
            report["application_main"] is True and trace["cpl"] == 3 and
            trace["entry"]["target"] == "0x14003aeb0" and
            app["target"] == "0x140020e40" and app["argc"] == 4 and
            app["first_service"] == "GetEnvironmentVariableW" and
            app["first_service_returned"] is True and trace["nx_enabled"] is True and
            trace["same_address_space"] is True and trace["entry_returned"] is False,
            "not the signed launcher boundary")
    require(report["xul"] is False and report["browser_window"] is False and
            report["firefox_running"] is False and set(report["inputs"]["images"]) == CLOSURE,
            "inconsistent five-image report")
    if route:
        folder = [b for b in trace["bindings_before_shell_requery"]
                  if b["module"] == "shell32.dll" and b["symbol"] == FOLDER]
        require(len(folder) == 1 and folder[0]["caller"] == "firefox.exe" and
                folder[0]["resolved"] is True and folder[0]["calls_before_shell_requery"] == 1 and
                folder[0]["returned_rax_before_shell_requery"] == ["0x0"] and
                folder[0]["slot_rva"] == "0x754a8" and folder[0]["name_rva"] == "0x6e34c",
                "the EXE delayed folder call did not return S_OK")
        policy = trace["policy"]
        require(policy["child_process_requested"] is True and
                policy["child_process_created"] is False and policy["last_error"] == 367 and
                policy["remote_calls"] == 0 and trace["com"]["com_activation_hresult"] == "0x80040154",
                "unexpected child or COM outcome")
        require(trace["delays"]["observed_cold_resolutions"] == 18 and
                trace["blocked_request"] == REQUEST and trace["shell_requery_returned"] is False,
                "not the non-returning dynamic requery")
        expected = 608, 600, "0x242", "GetProcAddress", 52056, 88
        detail = dict(exe_folder_hresult="0x0", child_last_error=367, com_hresult="0x80040154",
                      blocked_request=REQUEST, shell_requery_returned=False)
    else:
        folder = [b["returned_values"] for b in trace["late_bindings"]
                  if b["module"] == "shell32.dll" and b["name"] == FOLDER]
        require(folder == [["0x80004001"]], "different M18 folder result")
        expected = 237, 231, "0x3c5", "IsWow64Process", 36101, 66
        detail = dict(exe_folder_hresult=folder[0][0])
    actual = (trace["transitions"], trace["service_entries"], trace["blocked_op"],
              trace["blocked_service"], trace["verified_rx_bytes"], len(report["rejected"]))
    require(actual == expected, "different stop; not proof of progress")
    return dict(firmware=fw, firefox_exe=True, launcher_main=app["target"],
                first_returned=app["first_service"], **detail,
                blocked=trace["blocked_service"], op=trace["blocked_op"],
                service_entries=trace["service_entries"], transitions=trace["transitions"],
                normalized_pc_sha256=trace["normalized_pc_sha256"],
                service_order_sha256=trace["service_order_sha256"],
                verified_rx_bytes=trace["verified_rx_bytes"], rejected=len(report["rejected"]),
                xul=False, browser_window=False, local_page=False)


def read_case(case, fw, *, archived, route_digest=None):
    route = route_digest is not None
    raw = (case / ("route.json" if route else "application.json")).read_bytes()
    if archived or route:
        checked(raw, route_digest if route else REPORT[fw], "archived startup report")
    report = json.loads(raw)
    boot = json.loads(checked((case / "boot.json").read_bytes(), report["boot_sha256"], "boot record"))
    checked((case / "serial.log").read_bytes(), report["serial_sha256"], "serial record")
    return summarize(report, boot, fw, route=route)


def archive(bundle=None):
    cases = []
    result = {"source": ("supplied M19" if bundle else "committed M18") +
                        " reports only; no new boot or CPU replay", "cases": cases}
    if bundle:
        files = json.loads(checked((bundle / "manifest.json").read_bytes(),
                                    M19_MANIFEST, "M19 manifest"))["files"]
        sources = {}
        for name in M19_SOURCES:
            key = "source/" + name
            checked((bundle / key).read_bytes(), files[key], key)
            sources[key] = files[key]
        result["source_sha256"] = sources
    for fw in REPORT:
        name = "exe-" + fw + "-on"
        if bundle:
            path = "evidence/exe/" + name
            cases.append(read_case(bundle / path, fw, archived=True, route_digest=files[path + "/route.json"]))
        else:
            cases.append(read_case(ARCHIVE / name, fw, archived=True))
    for key in ("normalized_pc_sha256", "service_order_sha256"):
        require(cases[0][key] == cases[1][key], "different recorded execution paths")
    return result


def run_command(opts):
    # This gate's live mode captures screenshots before proof. Never use live mode.
    return [sys.executable, "-B", str(GATE), str(opts.iso.resolve()), str(opts.case.resolve()),
            "--release", str(opts.release.resolve()), "--inputs", str(opts.inputs.resolve()), "--rdrand",
            *(["--uefi"] if opts.firmware == "uefi" else []), "--replay"]


def run(opts):
    if opts.mode == "archive":
        return archive(opts.m19)
    require(opts.mode == "replay" and opts.release.is_dir() and opts.inputs.is_dir() and
            opts.iso.is_file() and opts.case.is_dir(), "need an existing private M18 case and exact inputs")
    require(GATE.is_file(), "use a complete checkout with the original M18 EXE gate")
    require(not opts.case.is_symlink() and ROOT not in opts.case.resolve().parents and
            ROOT != opts.case.resolve(), "keep the private case outside this checkout")
    subprocess.run(run_command(opts), check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    result = read_case(opts.case, opts.firmware, archived=False)
    return {"source": "M18 private CPU replay only", "cases": [result]}


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest="mode", required=True)
    records = modes.add_parser("archive", help="cross-check records; M18 by default")
    records.add_argument("--m19", type=Path, help="directory containing supplied M19 manifest.json")
    sub = modes.add_parser("replay", help="only an existing, complete private M18 case")
    sub.add_argument("--firmware", required=True, choices=REPORT)
    for option in ("release", "inputs", "iso", "case"):
        sub.add_argument("--" + option, type=Path, required=True)
    try:
        print(json.dumps(run(parser.parse_args()), indent=2))
    except subprocess.CalledProcessError:
        parser.exit(2, "original M18 gate failed; retain private evidence locally for review\n")
    except (OSError, KeyError, ValueError, TypeError) as error:
        parser.exit(2, "startup check stopped: " + str(error) + "\n")


if __name__ == "__main__":
    main()
