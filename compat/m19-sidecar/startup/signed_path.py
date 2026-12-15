#!/usr/bin/env python3
"""Read-only, offline, pinned 157.0 call-site audit. Does not launch Windows code."""
import argparse
import json
import mmap
import os
from pathlib import Path
import struct
import subprocess
import sys

from probe import FOLDER, ROOT, checked, require

sys.path.insert(0, str(ROOT / "compat/firefox-acceptance"))
import prepare
from launch_graph import ReadOnlyPE

ORDER = ["mozglue.dll", "nss3.dll", "gkcodecs.dll", "lgpllibs.dll", "xul.dll"]
BOOTSTRAP = "XRE_GetBootstrap"


def relative(pe, site, opcode):
    """Check a fixed, signed RIP-relative reference; not a general decoder."""
    at = pe.at(site, len(opcode) + 4)
    require(pe.data[at:at + len(opcode)] == opcode, "wrong instruction at " + hex(site))
    return site + len(opcode) + 4 + pe.n("i", at + len(opcode))[0]


def check_calls(pe, calls, guard):
    iat = {}
    start, size = pe.descriptor(1)
    for off in range(0, size, 20):
        names, _, _, module, table = pe.n("5I", pe.at(start + off, 20))
        if not module:
            break
        for j in range(4096):
            ref, = pe.n("Q", pe.at((names or table) + j*8, 8))
            if not ref:
                break
            if ref < 1 << 32:
                iat[table + j*8] = pe.name(ref + 2)
    for site, symbol in calls.items():
        slot = relative(pe, site, b"\xff\x15")
        require(iat.get(slot) == symbol, "unexpected call at " + hex(site))
    config, size = pe.descriptor(10)
    require(size >= 128, "truncated load configuration")
    dispatch, = pe.n("Q", pe.at(config + 120, 8))
    require(relative(pe, guard, b"\xff\x15") + pe.identity["image_base"] == dispatch,
            "call is not through GuardCFDispatchFunctionPointer")
    return {**{hex(site): symbol for site, symbol in calls.items()}, hex(guard): "CFG dispatch"}


def shell_delays(pe):
    start, size = pe.descriptor(13)
    for off in range(0, size, 32):
        attrs, module, _, table, names, _, _, _ = pe.n("8I", pe.at(start + off, 32))
        if not module:
            return
        if pe.name(module).lower() != "shell32.dll":
            continue
        require(attrs == 1, "unexpected delay descriptor")
        for j in range(4096):
            ref, = pe.n("Q", pe.at(names + 8*j, 8))
            if not ref:
                break
            if ref < 1 << 32:
                yield pe.name(ref + 2), ref + 2, table + 8*j
    raise ValueError("delay descriptor lacks a terminator")


def signed_calls(inputs):
    exe = ReadOnlyPE(inputs / "firefox.exe")
    moz = ReadOnlyPE(inputs / "mozglue.dll")
    require([row for row in shell_delays(exe) if row[0] == FOLDER] == [(FOLDER, 0x6E34C, 0x754A8)],
            "wrong EXE folder delay")
    require(not list(shell_delays(moz)) and all(name != FOLDER for _, name in moz.ordinary()),
            "unexpected MOZ folder import")
    shell = relative(moz, 0x56E98, b"\x48\x8d\x0d")
    name = relative(moz, 0x56EAA, b"\x48\x8d\x15")
    ptr = moz.at(shell, 16)
    require(moz.data[ptr:ptr+16].decode("utf-16le") == "shell32\0" and
            name == 0x9C98E and moz.name(name) == FOLDER, "wrong dynamic shell query")
    dynamic = check_calls(moz, {0x56E9F: "LoadLibraryW", 0x56EB4: "GetProcAddress"}, 0x56EDD)

    # These are observed instruction locations in the authenticated PE, not
    # claims about dynamic coverage. Both call sites lie inside launcher main.
    sites = (0x232CD, 0x23467)
    require(all(relative(exe, site, b"\xe8") == 0x263F0 for site in sites), "wrong helper calls")
    start, size = exe.descriptor(3)
    spans = {exe.n("2I", exe.at(start + i, 12)) for i in range(0, size, 12)}
    require({(0x20E40, 0x24A3F), (0x263F0, 0x26E74)} <= spans, "changed function ranges")
    require(exe.name(0x264E7) == "xul.dll" and exe.name(0x68DF4) == "\\dependentlibs.list" and
            exe.name(relative(exe, 0x2656E, b"\x48\x8d\x0d")) == "MOZ_RUN_GTEST" and
            exe.name(relative(exe, 0x26A20, b"\x48\x8d\x15")) == BOOTSTRAP,
            "changed loader literals")
    mode = exe.at(relative(exe, 0x265AF, b"\x48\x8d\x15"), 6)
    require(exe.data[mode:mode+6].decode("utf-16le") == "rt\0" and
            exe.n("I", exe.at(0x26688, 4))[0] == 8, "changed list mode or LoadLibraryExW flags")
    loader = check_calls(exe, {0x26575: "getenv", 0x265A9: "MultiByteToWideChar",
                               0x265B9: "_wfopen", 0x265F1: "fgets", 0x2668C: "LoadLibraryExW",
                               0x26A07: "fclose", 0x26A27: "GetProcAddress"}, 0x26A48)
    return dict(mozglue_dynamic_name_rva=hex(name), mozglue_calls=dynamic,
                exe_main_calls_to_0x263f0=list(map(hex, sites)), exe_list_calls=loader)


def bootstrap(data, opt):
    """Find the exact, nonforwarded bootstrap in the already pinned xul.dll."""
    sections = []
    first = opt + struct.unpack_from("<H", data, opt-4)[0]
    for i in range(struct.unpack_from("<H", data, opt-18)[0]):
        pos = first + i*40
        start, size, raw = struct.unpack_from("<III", data, pos+12)
        flags, = struct.unpack_from("<I", data, pos+36)
        sections.append((start, size, raw, flags))

    def at(rva, size, *, code=False):
        for start, n, raw, flags in sections:
            if start <= rva and rva + size <= start + n:
                require(not code or flags & 0xE0000000 == 0x60000000, "target not RX")
                return raw + rva - start
        raise ValueError("not a file-backed XUL reference")

    directory, size = struct.unpack_from("<II", data, opt+112)
    base, total, count, eat, labels, ordinals = struct.unpack_from("<6I", data, at(directory, 40)+16)
    key = BOOTSTRAP.encode("ascii") + b"\0"
    for i in range(count):
        ref, = struct.unpack_from("<I", data, at(labels + 4*i, 4))
        start = at(ref, len(key))
        if data[start:start+len(key)] != key:
            continue
        index, = struct.unpack_from("<H", data, at(ordinals + 2*i, 2))
        require(index < total and base + index == 17, "unexpected bootstrap ordinal")
        rva, = struct.unpack_from("<I", data, at(eat + 4*index, 4))
        require(rva == 0x1970E70 and not directory <= rva < directory + size, "unexpected XUL target")
        at(rva, 1, code=True)
        return dict(symbol=BOOTSTRAP, ordinal=base + index, rva=hex(rva))
    raise ValueError("bootstrap not exported")


def audit(release, inputs):
    prepare.verify_signed(release)
    manifest = prepare.verify_prepared(inputs, launcher_closure=True)
    core = release / "core"
    hashes = prepare.authenticate(core)
    require(hashes == manifest["core_files"], "prepared images and release disagree")
    listing = "dependentlibs.list"
    order = checked((core / listing).read_bytes(), hashes[listing], listing).decode("ascii").splitlines()
    require(order == ORDER, "unexpected dependency order")
    result = dict(scope="Static signed inputs; not a VM execution or admission test",
                  authentication=manifest["signature"], core_sha256=prepare.TREE,
                  dependentlibs_sha256=hashes[listing], **signed_calls(inputs), dependencies=[])
    for name in order:
        with (core / name).open("rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as data:
            checked(data, hashes[name], name)
            opt = struct.unpack_from("<I", data, 60)[0] + 24
            base, = struct.unpack_from("<Q", data, opt+24)
            size, = struct.unpack_from("<I", data, opt+56)
            require(base == 0x180000000 and size % 4096 == 0, "unexpected DLL layout")
            result["dependencies"].append(dict(name=name, sha256=hashes[name], preferred=hex(base),
                                               image_bytes=size, pages_4k=size//4096))
            if name == "xul.dll":
                result["xul_export"] = bootstrap(data, opt)
    return result


if __name__ == "__main__":
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--release", required=True, type=Path)
    parser.add_argument("--inputs", required=True, type=Path)
    args = parser.parse_args()
    try:
        print(json.dumps(audit(args.release, args.inputs), indent=2))
    except (OSError, KeyError, ValueError, struct.error, subprocess.SubprocessError) as error:
        parser.exit(2, "signed startup check failed: " + type(error).__name__ + "\n")
