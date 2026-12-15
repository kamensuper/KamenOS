#!/usr/bin/env python3
"""Offline BIOS + UEFI acceptance. Exit 0 = full demo, 3 = verified partial, 2 = invalid/blocked."""
import argparse
import contextlib
import json
from itertools import zip_longest
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time

from archive import require, sha

REPO = Path(__file__).resolve().parents[3]
LIMIT = 64 * 1024 * 1024


def command(iso, cpu, filt, ovmf=None):
    """No guest networking, writable image, shared folder, server, or host PE execution."""
    def file(path):
        return str(path.resolve(strict=True)).replace(",", ",,")

    argv = ["qemu-system-x86_64", "-no-user-config", "-M", "q35", "-accel", "tcg",
            "-cpu", cpu, "-smp", "1", "-m", "512", "-boot", "d", "-display", "none",
            "-vga", "std", "-nic", "none", "-monitor", "none", "-qmp", "stdio",
            "-no-reboot", "-serial", "file:serial.log", "-drive",
            "if=ide,index=2,media=cdrom,format=raw,readonly=on,file=" + file(iso),
            "-d", "in_asm,cpu,nochain", "-D", "entry.log", "-dfilter", filt]
    if ovmf:
        argv += ["-drive", "if=pflash,format=raw,unit=0,readonly=on,file=" + file(ovmf),
                 "-drive", "if=pflash,format=raw,unit=1,file=guest-vars.fd"]
    return argv


class Guest:
    def __init__(self, process, directory, seconds):
        from boot_guest import Monitor
        self.process, self.path = process, directory
        self.deadline = time.monotonic() + seconds
        self.monitor = Monitor(process)

    def read(self, name):
        path = self.path / name
        if not path.exists():
            return b""
        with path.open("rb") as f:
            data = f.read((LIMIT if name == "entry.log" else 2**20) + 1)
        require(len(data) <= (LIMIT if name == "entry.log" else 2**20), "oversized " + name)
        return data

    def wait(self, reason, predicate):
        while time.monotonic() < self.deadline:
            require(self.process.poll() is None, "guest stopped before " + reason)
            raw = self.read("serial.log")
            require(not any(x in raw for x in (b"PANIC:", b"CPU exception ", b"triple fault")),
                    "guest fault before " + reason)
            trace = self.path / "entry.log"
            require(not trace.exists() or trace.stat().st_size < LIMIT, "trace size limit reached")
            value = predicate(raw)
            if value:
                return value
            time.sleep(0.15)
        raise TimeoutError("no " + reason)

    def poweroff(self):
        from boot_firefox import SHUTDOWN
        self.wait("KamenOS desktop", lambda log: b"desktop: started at" in log)
        time.sleep(1)
        before = len(self.read("serial.log"))
        self.monitor.key("ctrl", "alt", "t", hold=90)
        time.sleep(1)
        self.monitor.line("poweroff")
        require(self.process.wait(timeout=20) == 0 and
                self.read("serial.log")[before:].count(SHUTDOWN.encode()) == 1,
                "no clean keyboard shutdown")


@contextlib.contextmanager
def boot(args, result, filt):
    from boot_firefox import cpu_name, prepare
    with tempfile.TemporaryDirectory(dir=args.out) as tmp, contextlib.ExitStack() as stack:
        work = Path(tmp)
        # Empty anonymous RAM fd only. No framebuffer request until the
        # authenticated Gecko window has passed the CPU and paint gates.
        fd = None
        if args.page:
            fd = os.memfd_create("kwin-page")
            stack.callback(os.close, fd)
        uefi = result["firmware"] == "uefi"
        if uefi:
            for name in ("ovmf_code", "ovmf_vars"):
                path = getattr(args, name)
                require(path.is_file(), "missing " + name)
                result[name + "_sha256"] = prepare.digest(path)
            require(result["ovmf_code_sha256"] != result["ovmf_vars_sha256"], "same OVMF files")
            shutil.copyfile(args.ovmf_vars, work / "guest-vars.fd")
        cpu = cpu_name(True, result["rdrand"])
        argv = command(args.iso, cpu, filt, args.ovmf_code if uefi else None)
        with (work / "qemu.log").open("xb") as err, subprocess.Popen(
                argv, cwd=work, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=err,
                pass_fds=(fd,) if fd is not None else ()) as proc:
            try:
                result.update(boot_attempted=True, cpu=cpu, network=False, guest_disks=0)
                vm = Guest(proc, work, args.timeout)
                vm.frame_fd = fd
                result["qemu"] = vm.monitor.version["qemu"]
                yield vm
            finally:
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait()


# This vocabulary is deliberately closed. Never echo a guest line, exception
# detail, address, argument or register image into a shareable result.
LABELS = {
    "cmdline:": "boot.command", "KWIN:": "boot.controls",
    "KWIN-FF: source ": "FF.source", "KWIN-FF: pe ": "FF.pe",
    "KWIN-FF: link ": "FF.link", "KWIN-FF: runtime ": "FF.runtime",
    "KWIN-FF: policy ": "FF.policy", "KWIN-FF: dryframe ": "FF.dryframe",
    "KWIN-FF: cfg-control ": "FF.cfg-control", "KWIN-MOZ: guard ": "MOZ.guard",
    "KWIN-EXE: admitted=": "EXE.admission", "KWIN-EXE: attach ": "EXE.attach",
    "KWIN-EXE: application slot=1 ": "EXE.tls1", "KWIN-EXE: application slot=2 ": "EXE.tls2",
    "KWIN-EXE: application slot=0 ": "EXE.main", "KWIN-EXE: phase=": "EXE.phase",
    "KWIN-EXE: STOP ": "EXE.stop",
}
REFUSALS = {"242": "GetProcAddress", "3c5": "IsWow64Process", "0": "none"}
FIELDS = ("status", "calls", "services", "cfg", "refused", "returned", "complete",
          "browser", "phase", "stage", "reason", "reclaimed", "published")


def first_mismatch(expected, observed):
    def describe(line):
        if line is None:
            return {"case": "absent"}, {}
        label = next((name for prefix, name in LABELS.items() if line.startswith(prefix)), "unknown")
        info, fields = {"case": label}, {}
        if label.startswith("EXE."):
            for word in line.split():
                name, sep, value = word.partition("=")
                if sep and name in FIELDS:
                    fields[name] = value if name not in fields else None
            if "refused" in fields:
                info["refusal"] = REFUSALS.get(fields["refused"], "unknown")
        return info, fields

    for number, (a, b) in enumerate(zip_longest(expected, observed), 1):
        if a != b:
            before, left = describe(a)
            after, right = describe(b)
            return dict(row=number, expected=before, observed=after,
                        changed_fields=[k for k in FIELDS if left.get(k) != right.get(k)])
    return None


def transcript(oracle, raw, fw, rows, result):
    from boot_firefox import COMMAND, serial
    try:
        oracle.check_log(raw, fw, rows)
    except ValueError as exc:
        if str(exc) == "unexpected EXE transcript":
            lines = [serial.TIMESTAMP.sub("", serial.OVMF.sub("", line.rstrip("\r")))
                     for line in raw.decode("utf-8", "replace").split("\n")]
            observed = [s for s in lines if s.startswith("cmdline:") or "KWIN" in s]
            command_line = COMMAND.replace("kwin-firefox", "kwin-ff-exe")
            expected = [command_line, *serial.SUITE, *serial.PROTECTIONS, *rows]
            result["first_mismatch"] = first_mismatch(expected, observed)
        raise


def failure(exc):
    if str(exc) in {
        "unexpected EXE transcript", "failed guest controls", "wrong firmware",
        "missing desktop, recovery or shutdown", "missing KamenOS ISO",
        "missing official release directory", "missing five-file launcher closure",
        "missing ovmf_code", "missing ovmf_vars", "same OVMF files",
        "wrong QEMU filter or missing executable bit", "no clean keyboard shutdown",
        "no unique pinned XUL payload in ISO; not a Gecko build",
        "trace size limit reached", "no signed launcher-main proof",
        "invalid XUL base or overlap with launcher closure", "wrong xul.dll",
        "WndProc not a signed XUL runtime function", "different native HWND",
        "no KamenOS desktop", "no signed Gecko evidence", "no fresh local HTML pattern",
        "no keyboard-driven repaint on the same window", "no browser window close",
    }:
        return str(exc)
    if isinstance(exc, OSError) and exc.strerror:
        return type(exc).__name__ + ": " + os.strerror(exc.errno) if exc.errno else type(exc).__name__
    return type(exc).__name__ + " during private verification"


def launcher(args, result):
    """Reuse the pinned PE, serial, TCG and mutation oracles, NOT the screenshot driver."""
    import boot_exe
    import application_log
    import exe_image
    from boot_firefox import require
    if args.profile == "route":
        import route_log as oracle
    else:
        oracle = application_log
    fw, rng = result["firmware"], result["rdrand"]
    # This upstream branch of capture() authenticates the ISO, driver, command
    # and filter, then returns BEFORE creating any directory or booting QEMU.
    verify = argparse.Namespace(iso=args.iso, release=args.release, inputs=args.inputs,
                                verify_capture=True, replay=False)
    source = boot_exe.capture(verify)
    pes, _ = exe_image.validate_inputs(args.inputs, source["images"])
    rows = oracle.events(source["images"], rng)
    result["kernel_sha256"] = source["kernel_sha256"]
    with boot(args, result, boot_exe.FILTER) as vm:
        vm.poweroff()
        raw, serial = vm.read("entry.log"), vm.read("serial.log")
    result.update(cpu_trace_sha256=sha(raw), serial_sha256=sha(serial))
    transcript(oracle, serial, fw, rows, result)
    require(0 < len(raw) < LIMIT, "invalid CPU trace")
    if args.profile == "route" and rng:
        entries = oracle.delays.cold_entries(pes)
        samples, observed, meta = oracle.route.parse(raw, pes)
        proof = oracle.route.proof(samples, observed, meta, pes, entries)
        controls = oracle.controls.mutations(serial, rows, fw, raw, pes, samples, observed, entries)
    else:
        proof = application_log.app.check_trace(raw, pes, rng)
        controls = application_log.mutations(raw, serial, rows, fw, pes, rng)
    require(proof["firefox_exe"] is rng and proof.get("application_main", False) is rng and
            len(controls) >= ((88 if args.profile == "route" else 66) if rng else 10),
            "unexpected EXE result or missing controls")
    result.update(firefox_exe=rng, launcher_main=rng, xul_mapped=False, xul_executed=False,
                  firefox_window=False, local_page=False, keyboard_shutdown=True,
                  negative_controls=len(controls),
                  transitions=proof.get("transitions"), service_entries=proof.get("service_entries"),
                  blocked_service=proof.get("blocked_service"), blocked_op=proof.get("blocked_op"),
                  observed_cold_resolutions=proof.get("delays", {}).get("observed_cold_resolutions"),
                  child_process_created=proof.get("policy", {}).get("child_process_created"),
                  child_last_error=proof.get("policy", {}).get("last_error"),
                  verified_rx_bytes=proof.get("verified_rx_bytes"),
                  stop=proof.get("blocked_request", proof.get("blocked_service", "no entropy")))


def run(args, fw, rng):
    result = dict(profile=args.profile, firmware=fw, rdrand=rng, boot_attempted=False,
                  firefox_exe=None, launcher_main=None, xul_mapped=None, xul_executed=None,
                  firefox_window=None, local_page=None, friday_demo=False, verified=False)
    try:
        require(args.iso.is_file(), "missing KamenOS ISO")
        require(args.release.is_dir(), "missing official release directory")
        require(args.inputs.is_dir(), "missing five-file launcher closure")
        from boot_firefox import prepare
        result["iso_sha256"] = prepare.digest(args.iso)
        photo = None
        if args.profile == "gecko":
            from gecko import run_gecko
            photo = run_gecko(args, result, boot)
        else:
            launcher(args, result)
        require(prepare.digest(args.iso) == result["iso_sha256"], "ISO changed while running")
        if photo:
            require(all(result[name] is True for name in (
                "firefox_exe", "launcher_main", "xul_executed", "xre_get_bootstrap", "firefox_window",
                "local_page", "window_closed", "keyboard_shutdown")), "unqualified frame")
            name = fw + "-local-page.png"
            with (args.out / name).open("xb") as f:
                f.write(photo)
            result.update(friday_demo=True, screenshot=name, screenshot_sha256=sha(photo))
        result["verified"] = True
    except Exception as exc:
        # Keep raw traces, register dumps, GPG diagnostics and output private.
        result["error"] = failure(exc)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, default=REPO, help="trusted source matching this build")
    for arg in ("iso", "release", "inputs", "out"):
        parser.add_argument("--" + arg, type=Path, required=True)
    parser.add_argument("--profile", choices=["m18", "route", "gecko"], default="m18")
    parser.add_argument("--firmware", choices=["bios", "uefi", "both"], default="both")
    parser.add_argument("--entropy", choices=["on", "off", "both"], default="on")
    parser.add_argument("--timeout", type=int, default=150)
    parser.add_argument("--xul", type=Path, help="locally staged pinned xul.dll")
    parser.add_argument("--xul-base", type=lambda x: int(x, 0), help="owner-confirmed mapped base")
    parser.add_argument("--wndproc-rva", type=lambda x: int(x, 0), help="signed browser WndProc RVA")
    parser.add_argument("--page", action="store_true", help="require interactive offline HTML proof")
    for k in ("CODE", "VARS"):
        var = "OVMF_" + k
        parser.add_argument("--ovmf-" + k.lower(), type=Path,
                            default=os.getenv(var, "/usr/share/OVMF/" + var + "_4M.fd"))
    args = parser.parse_args()
    if args.profile == "gecko":
        if not args.xul or not args.xul_base or args.entropy != "on":
            parser.error("gecko requires --xul, --xul-base and --entropy on")
        if args.page and not args.wndproc_rva:
            parser.error("--page requires --wndproc-rva")
    elif args.xul or args.xul_base or args.wndproc_rva or args.page:
        parser.error("XUL and page options require --profile gecko")
    if not 10 <= args.timeout <= 1800:
        parser.error("use 10–1800 seconds")
    os.umask(0o077)
    try:
        args.out.mkdir(mode=0o700, parents=True, exist_ok=False)
    except OSError:
        parser.error("choose a fresh private --out directory")
    sys.path.insert(0, str(args.repo.resolve() / "compat/firefox-acceptance"))
    rows = []
    for fw in (["bios", "uefi"] if args.firmware == "both" else [args.firmware]):
        for rng in ([True, False] if args.entropy == "both" else [args.entropy == "on"]):
            result = run(args, fw, rng)
            rows.append(result)
            name = fw + ("-on.json" if rng else "-off.json")
            with (args.out / name).open("x") as f:
                json.dump(result, f, sort_keys=True, indent=2)
                f.write("\n")
            print(json.dumps(result, sort_keys=True), flush=True)
    if not all(row["verified"] for row in rows):
        return 2
    if len({row["iso_sha256"] for row in rows}) != 1:
        print("Different ISOs across boots", file=sys.stderr)
        return 2
    return 0 if all(row["friday_demo"] for row in rows) else 3


if __name__ == "__main__":
    sys.exit(main())
