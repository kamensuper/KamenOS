"""Opt-in positive profile. Nothing in M18 or the 608-transition ISO can pass it."""
import io
import mmap
import os

from archive import require, sha
import page
import tracecheck


def source(args, result):
    from boot_firefox import prepare, identity
    from launch_graph import ReadOnlyPE
    from reader_fs import iso_file, RootFS

    prepare.verify_signed(args.release)
    prepared = prepare.verify_prepared(args.inputs, launcher_closure=True)
    require(prepared["core_files"]["xul.dll"] == tracecheck.XUL_DIGEST, "wrong XUL pin")
    profile = tracecheck.Profile(ReadOnlyPE(args.inputs / "firefox.exe"), args.xul,
                                 args.xul_base, args.wndproc_rva)
    seed = None
    with args.iso.open("rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as disc:
        off, size = iso_file(disc, b"KAMENOS.ELF;1")
        require(0 < size < 384*1024*1024, "unexpected KamenOS kernel extent")
        kernel = disc[off:off+size]
        loads = identity.elf_loads(kernel)

        def embedded(name, data):
            pos = kernel.find(data)
            end = pos + len(data)
            matches = [(lo, hi, flags, va) for lo, hi, flags, va in loads if pos < hi and lo < end]
            require(pos >= 0 and kernel.find(data, pos+1) == -1 and len(matches) == 1,
                    "absent or ambiguous payload: " + name)
            lo, hi, flags, va = matches[0]
            require(lo <= pos and end <= hi and flags == 4 and (va+pos-lo) % 4096 == 0,
                    "payload not page-aligned R--: " + name)

        for name, (_, digest) in prepare.LAUNCHER_CLOSURE.items():
            data = (args.inputs / name).read_bytes()
            require(sha(data) == digest, "changed closure")
            embedded(name, data)
        xul = profile.data
        index = disc.find(xul)
        require(index >= 0 and disc.find(xul, index+1) < 0,
                "no unique pinned XUL payload in ISO; not a Gecko build")
        if off <= index < off+size:
            embedded("xul.dll", xul)
        else:
            require(iso_file(disc, b"XUL.DLL;1") == (index, len(xul)), "unknown XUL extent")
        result.update(kernel_sha256=sha(kernel), xul_source_sha256=tracecheck.XUL_DIGEST,
                      xul_payload_present=True, xul_base=hex(args.xul_base))
        if args.page:
            content, facts = RootFS(disc).lookup(page.GUEST_PATH)
            seed = page.identify(content)
            require(disc.find(content) == facts["offset_in_iso"] and
                    disc.find(content, facts["offset_in_iso"]+1) < 0 and seed.encode() not in kernel,
                    "missing, duplicate or baked-in HTML")
            result["html_sha256"] = sha(content)
    return profile, seed


def sample(vm, result, seed, keys=""):
    """Read QMP into anonymous RAM only, after proving a signed live window."""
    require(all(result.get(k) is True for k in (
        "firefox_exe", "launcher_main", "xul_executed", "xre_get_bootstrap",
        "firefox_window", "window_visible")) and result.get("window_closed") is False,
        "refusing to sample an unqualified display")
    from PIL import Image
    fd = vm.frame_fd
    require(os.path.samefile(f"/proc/{vm.process.pid}/fd/{fd}", f"/proc/self/fd/{fd}"),
            "QEMU did not inherit the anonymous frame descriptor")
    os.ftruncate(fd, 0)
    try:
        vm.monitor.cmd("screendump", filename=f"/proc/self/fd/{fd}", format="png")
        count = os.fstat(fd).st_size
        require(0 < count <= 16*1024*1024, "invalid QMP frame size")
        data = os.pread(fd, count, 0)
        with Image.open(io.BytesIO(data), formats=["PNG"]) as image:
            require(image.width <= 8192 and image.height <= 4320, "oversized display")
            spot = page.locate(image.convert("RGB").tobytes(), image.width, image.height, seed, keys)
        return (spot, data) if spot else None
    finally:
        os.ftruncate(fd, 0)


def run_gecko(args, result, boot):
    from boot_firefox import live_trace, serial
    profile, seed = source(args, result)
    result.update(local_page=False, xre_get_bootstrap=False)
    photo = None
    target = None
    keys = None
    with boot(args, result, profile.filter) as vm:
        def update(partial=True):
            raw = vm.read("entry.log")
            seen = tracecheck.frames(raw, profile, live_trace._record, partial)
            proof, hwnd, win = tracecheck.evidence(seen, profile)
            result.update(proof)
            if target is not None:
                require(hwnd == target, "different native HWND")
            if not partial:
                result["cpu_trace_sha256"] = sha(raw)
            return hwnd, win

        def ready(log):
            hwnd, win = update()
            if b"KWIN-EXE: STOP " in log and b"reclaimed=1" in log:
                # A legitimate stop can prove an earlier step, never a page.
                return "stopped"
            if profile.proc:
                return "window" if hwnd and win and result["window_visible"] else None
            return "executed" if result["xul_executed"] else None

        def guest_identity(log):
            fw = b"UEFI" if result["firmware"] == "uefi" else b"legacy BIOS"
            require(log.count(b" starting, firmware: "+fw) == 1 and
                    b"falsfs: mounted" in log and b"from ram0" in log and
                    serial.inspect(log, require_desktop=True, protect=True)["ok"],
                    "wrong firmware or missing guest controls")

        stage = vm.wait("signed Gecko evidence", ready)
        if stage == "window":
            guest_identity(vm.read("serial.log"))
            target, win = update()
            if args.page:
                def before(_):
                    update()
                    return sample(vm, result, seed)

                location, _ = vm.wait("fresh local HTML pattern", before)
                _, win = update()
                old_keys, old_paints = len(win["keys"]), len(win["paints"])
                keys = page.challenge()
                for key in keys:
                    vm.monitor.key(key)

                def responds(_):
                    _, w = update()
                    typed = w["keys"][old_keys:]
                    if len(typed) < len(keys):
                        return False
                    require("".join(k for _, k in typed) == keys, "different key sequence")
                    if len(w["paints"]) <= old_paints or w["paints"][-1] <= typed[-1][0]:
                        return False
                    frame = sample(vm, result, seed, keys)
                    return frame[1] if frame and frame[0] == location else None

                photo = vm.wait("keyboard-driven repaint on the same window", responds)
                result.update(local_page=True, challenge_sha256=sha(keys.encode()))
            vm.monitor.key("ctrl", "w")
            vm.wait("browser window close", lambda _: "closed" in update()[1])
        vm.poweroff()
        log = vm.read("serial.log")
        guest_identity(log)
        _, final = update(False)
        require(result["launcher_main"], "no signed launcher-main proof")
        if photo:
            require(final and final["closed"] > final["paints"][-1] and
                    "".join(k for _, k in final["keys"][old_keys:]) == keys,
                    "lost window or changed key sequence")
        result.update(serial_sha256=sha(log), keyboard_shutdown=True)
    return photo
