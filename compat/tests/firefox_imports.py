#!/usr/bin/env python3
"""Offline, non-executing dependency inventory for Mozilla Firefox 157.0 x64.

This deliberately accepts only the pinned English Windows payload. It does
not install software, download anything or invoke browser/OS code. All
counts are static lower bounds on requirements, NOT runtime coverage.
See compat/fixtures/FIREFOX.md for reproducible inputs and interpretation.
"""
import argparse
import hashlib
import json
import mmap
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

RELEASE = "https://archive.mozilla.org/pub/firefox/releases/157.0/"
INSTALLER = "win64/en-US/Firefox%20Setup%20157.0.exe"
SHA512 = ("8b3517df9d9e55a00aca4aa04023558030c8c8704d8aa0bd684607c19c49302e"
          "d778ee9d34d4b6e7fba3e6854df5c006bcec79c2ab8c024dc1cda8c36c85204a")
TREE_SHA256 = "5f6e702d9a7ae48277aa3b39d050768913a9903e7f39f0c387e88fea07133816"
# Baseline scope of the console probe. Matching names do not establish ABI
# support, and KamenOS does not dynamically load Firefox's bundled DLLs.
PROBE = {"kernel32.dll!" + x for x in ("GetStdHandle", "WriteFile", "ExitProcess")}


def digest(path, algorithm="sha256"):
    h = hashlib.new(algorithm)
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024*1024), b""):
            h.update(chunk)
    return h.hexdigest()


def authenticate(core):
    """Match all 73 files against the reference before interpreting PE fields."""
    if core.is_symlink() or not (core / "firefox.exe").is_file():
        raise ValueError("expected the unmodified core directory")
    manifest = {}
    for path in core.rglob("*"):
        if path.is_symlink():
            raise ValueError("links are not part of the Firefox reference")
        if not path.is_dir():
            if not path.is_file() or path.stat().st_size > 256*1024*1024:
                raise ValueError("unexpected file in Firefox core")
            manifest[path.relative_to(core).as_posix()] = digest(path)
    text = "".join(f"{h}  {name}\n" for name,h in sorted(manifest.items()))
    if len(manifest) != 73 or hashlib.sha256(text.encode()).hexdigest() != TREE_SHA256:
        raise ValueError("not the exact unmodified Firefox 157.0 win64 en-US core tree")
    return manifest


def inspect_pe(data):
    """Read metadata for the exact above release, not a general PE validator."""
    def num(fmt, offset):
        return struct.unpack_from("<"+fmt, data, offset)
    header = num("I", 60)[0]
    machine, count = num("HH", header+4)
    if machine == 0x14c:
        return None  # two non-browser x86 maintenance helpers
    opt = header + 24
    if machine != 0x8664 or num("H", opt)[0] != 0x20b:
        raise ValueError("non-AMD64 PE32+")
    table = opt + num("H", header+20)[0]
    sections = [num("III", table + 40*i + 12) for i in range(count)]
    def at(rva):
        for start, size, offset in sections:
            if start <= rva < start + size:
                return offset + rva - start
        raise ValueError(f"unmapped file RVA {rva:x}")
    def text(rva):
        pos = at(rva)
        end = data.find(b"\0", pos, pos+8192)
        if end == -1:
            raise ValueError("unexpectedly long PE name")
        return data[pos:end].decode("ascii")
    dirs = [num("II", opt+112+8*i) for i in range(num("I", opt+108)[0])]

    def imports(delay):
        # IMAGE_IMPORT_DESCRIPTOR or IMAGE_DELAYLOAD_DESCRIPTOR. New delay
        # tables in this release use RVAs rather than legacy absolute VAs.
        rva, size = dirs[13 if delay else 1]
        entries = []
        if not rva:
            return entries
        width = 32 if delay else 20
        for offset in range(0, size-width+1, width):
            row = num("8I" if delay else "5I", at(rva+offset))
            if not any(row):
                return sorted(entries)
            if delay and row[0] != 1:
                raise ValueError("legacy delay descriptor")
            module = text(row[1 if delay else 3]).lower()
            ptr = row[4] if delay else (row[0] or row[4])
            for i in range(65536):
                index = num("Q", at(ptr+8*i))[0]
                if not index:
                    break
                symbol = f"#{index & 0xffff}" if index >> 63 else text(index+2)
                entries.append(f"{module}!{symbol}")
            else:
                raise ValueError("unterminated lookup table")
        raise ValueError("unterminated import descriptor list")

    exports = {}
    base, length = dirs[0]
    if base:
        ordinal, slots, named, funcs, names, ids = num("6I", at(base)+16)
        for i in range(slots):
            address = num("I", at(funcs+4*i))[0]
            if address:
                exports[f"#{ordinal+i}"] = text(address) if base <= address < base+length else None
        for i in range(named):
            name = text(num("I", at(names+4*i))[0])
            slot = num("H", at(ids+2*i))[0]
            exports[name] = exports[f"#{ordinal+slot}"]
    features = {3:"exceptions", 5:"relocations", 9:"TLS", 10:"load_config",
                11:"bound_imports", 13:"delay_imports", 14:"CLR"}
    return {"normal": imports(False), "delay": imports(True), "exports": exports,
            "features": [k for i,k in features.items() if dirs[i][0]],
            "image_bytes": num("I", opt+56)[0]}


def closure(modules, roots, include_delayed):
    """Follow co-located x64 DLL names only; forwarders are NOT implementations."""
    todo = list(roots)
    seen, external, direct, unresolved = set(), set(), set(), set()
    while todo:
        key = todo.pop()
        if key in seen:
            continue
        seen.add(key)
        pe = modules[key]
        for request in pe["normal"] + (pe["delay"] if include_delayed else []):
            provider, symbol = request.split("!", 1)
            if provider not in modules:
                external.add(request)
            else:
                todo.append(provider)
                exports = modules[provider]["exports"]
                if symbol in exports and not exports[symbol]:
                    direct.add(request)
                else:
                    unresolved.add(request)
    names = {req.split("!",1)[0] for req in external}
    return {"roots": roots, "include_delay": include_delayed, "visited_modules": sorted(seen),
            "bundled_exact_exports": len(direct),
            "bundled_forwarders_or_missing": sorted(unresolved),
            "external_modules": len(names),
            "external_api_set_modules": sum(n.startswith(("api-ms-", "ext-ms-")) for n in names),
            "external_module_symbol_pairs": len(external),
            "probe_name_overlap_only": sorted(PROBE & external),
            "external_pairs_outside_probe_names": len(external - PROBE)}


def inventory(core, full):
    manifest = authenticate(core)
    images, ignored = {}, []
    for name in sorted(manifest):
        if not name.lower().endswith((".exe", ".dll")):
            continue
        with (core / name).open("rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as data:
            pe = inspect_pe(data)
        if pe is None:
            ignored.append(name)
        else:
            images[name] = pe
    root = {n.lower():item for n,item in images.items() if "/" not in n}
    def summary(mod):
        desc = {"image_bytes": mod["image_bytes"], "features": mod["features"]}
        for kind in ("normal", "delay"):
            imported = mod[kind]
            desc[kind] = {"entries": len(imported),
                          "modules": len({r.split("!",1)[0] for r in imported})}
        return desc
    report = {
        "schema": 1, "scope": "static inventory only; no PE execution or binding",
        "release": "Firefox 157.0 win64 en-US", "source": RELEASE+INSTALLER,
        "reference_installer_sha512": SHA512, "core_manifest_sha256": TREE_SHA256,
        "verified_core_files": len(manifest), "amd64_images": len(images),
        "excluded_x86": ignored, "started_firefox": False,
        "selected": {name:summary(root[name]) for name in
                     ("firefox.exe", "mozglue.dll", "xul.dll", "nss3.dll")},
        "launcher_normal": closure(root, ["firefox.exe"], False),
        # Gecko is a separate explicit root, not inferred as a static dependency.
        "launcher_and_gecko_normal": closure(root, ["firefox.exe", "xul.dll"], False),
        "launcher_and_gecko_with_delay": closure(root, ["firefox.exe", "xul.dll"], True),
    }
    if full:
        report["files"] = manifest
        report["images"] = images
    return report


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    source = cli.add_mutually_exclusive_group(required=True)
    source.add_argument("--core", type=Path, help="already extracted, unmodified core/")
    source.add_argument("--installer", type=Path, help="check SHA-512, extract temporarily via 7z")
    cli.add_argument("--full", action="store_true", help="include all file hashes and exact names")
    opt = cli.parse_args()
    if opt.installer:
        if digest(opt.installer, "sha512") != SHA512:
            raise ValueError("installer SHA-512 does not match Mozilla release")
        tool = shutil.which("7zz") or shutil.which("7z")
        if not tool:
            raise ValueError("7zz or 7z required for --installer")
        with tempfile.TemporaryDirectory() as work:
            subprocess.run([tool, "x", "-bso0", "-bsp0", "-o"+work,
                            str(opt.installer.resolve()), "core"], check=True)
            result = inventory(Path(work)/"core", opt.full)
    else:
        result = inventory(opt.core, opt.full)
    result["installer_checked"] = bool(opt.installer)
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, struct.error, subprocess.CalledProcessError) as err:
        sys.exit(f"Firefox inventory failed: {err}")
