#!/usr/bin/env python3
"""Verify the Mozilla inputs and their actual positions inside the boot kernel.

This module reads only the two or five known, hash-pinned PE images. The M9
Firefox inventory and ISO reader live beside it in a flat tool ZIP, or under
compat/tests and compat/reader-test in the source checkout.
"""
from pathlib import Path
import hashlib
import mmap
import struct
import sys
import prepare
from prepare import require

HERE = Path(__file__).resolve().parent
for subdir in ('tests', 'reader-test'):
    path = HERE.parent / subdir
    if path.is_dir():
        sys.path.insert(0, str(path))

import firefox_imports
import reader_fs
import launch_graph


def pe_facts(name, data):
    identity = prepare.describe(name, data)
    pe = firefox_imports.inspect_pe(data)
    image_size = pe['image_bytes']
    require(image_size == identity['image_bytes'], 'image size disagrees with PE')
    opt = struct.unpack_from('<I', data, 60)[0] + 24
    count = struct.unpack_from('<H', data, opt-18)[0]
    sections = opt + struct.unpack_from('<H', data, opt-4)[0]
    size = struct.unpack_from('<I', data, opt+108)[0]
    require(size == 16, 'wrong number of data directories')
    dirs = [struct.unpack_from('<II', data, opt+112+8*i) for i in range(size)]
    mask = sum(1 << i for i,(address, length) in enumerate(dirs) if address and length)
    lf_rva, lf_size = dirs[10]
    ranges = [struct.unpack_from('<III', data, sections + i*40 + 12) for i in range(count)]
    table = [disk+lf_rva-va for va, n, disk in ranges if va <= lf_rva and lf_rva + lf_size <= va+n]
    require(len(table) == 1 and lf_size >= 148, 'unmapped load-configuration metadata')
    flags = struct.unpack_from('<I', data, table[0]+144)[0]
    targets = struct.unpack_from('<Q', data, table[0]+136)[0]
    cookie = struct.unpack_from('<Q', data, table[0]+88)[0]
    expected_flags = 0x500 if name in prepare.TARGETS else 0x10417500
    require(flags == expected_flags and targets and 0 < cookie-identity['image_base'] < image_size,
            'missing expected protection metadata')
    return dict(**identity, directory_mask=mask, normal=len(pe['normal']), delay=len(pe['delay']),
                ordinals=sum('!#' in symbol for symbol in pe['delay']),
                cfg_targets=targets, guard_flags=flags, cookie_rva=cookie-identity['image_base'])


def elf_loads(elf):
    require(elf.startswith(b'\x7fELF\x02\x01\x01') and struct.unpack_from('<HH',elf,16) == (2,62),
            'not an executable x86-64 kernel ELF')
    ph = struct.unpack_from('<Q', elf, 32)[0]
    stride, n = struct.unpack_from('<HH', elf, 54)
    require(stride == 56 and 1 <= n < 128 and ph+n*stride <= len(elf), 'invalid program headers')
    loads = []
    for i in range(n):
        typ, flags, off, va, _, size, mem, _ = struct.unpack_from('<II6Q', elf, ph+i*stride)
        if typ == 1:
            require(off+size <= len(elf) and size <= mem, 'invalid loadable segment')
            loads.append((off, off+size, flags, va))
    require(loads, 'no segments')
    return loads


def inside(iso, inputs, closure=False, scheduled=False):
    """The PE bytes must be uniquely present in a read-only non-executable PT_LOAD."""
    signed = prepare.verify_prepared(inputs, launcher_closure=closure)
    with iso.open('rb') as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as disc:
        off, size = reader_fs.iso_file(disc, b'KAMENOS.ELF;1')
        require(0 < size <= 64*1024*1024, 'unrecognized kernel size')
        kernel = disc[off:off+size]
    loads = elf_loads(kernel)
    if closure:
        digest=signed['core_files']['mozwer.dll']
        require(digest=='dbe68aa13daad472f29462bb69f32970aebe5713bb8304b74c5b6e2634a3f3c1',
                'wrong WER registration identity')
        marker=b'KWIN-FF-WER\0'+bytes.fromhex(digest)
        p=kernel.find(marker)
        require(p>=0 and kernel.count(marker)==1 and
                [flags for lo,hi,flags,_ in loads if lo<=p and p+len(marker)<=hi]==[4],
                'WER catalogue is not unique, authentic and read-only')
    images = {}
    for name in (prepare.LAUNCHER_CLOSURE if closure else prepare.TARGETS):
        payload = (inputs/name).read_bytes()
        details = pe_facts(name, payload)
        p = kernel.find(payload)
        require(p >= 0 and kernel.find(payload, p+1) == -1, 'missing or repeated exact '+name)
        end = p+len(payload)
        overlaps = [(start, stop, flags, va) for start,stop,flags,va in loads if p < stop and start < end]
        require(len(overlaps) == 1, 'ambiguous ELF range: '+name)
        start, stop, flags, va = overlaps[0]
        require(flags == 4 and start <= p and end <= stop and not (va+p-start)%4096,
                'not page-aligned read-only .rodata: '+name)
        images[name] = dict(**details, iso_offset=off+p, elf_offset=p, elf_segment='R--',
                            staged_base=launch_graph.BASES[name])
    links = launch_graph.accounting(inputs, closure,scheduled)
    for name in images:
        code, data, providers, missing, first = links[name]
        if closure:
            pe = launch_graph.ReadOnlyPE(inputs/name)
            images[name]['policy'] = launch_graph.policy(pe)
            images[name]['startup'] = launch_graph.startup_facts(pe)
            if name=='vcruntime140.dll':
                images[name]['runtime'] = launch_graph.runtime_facts(pe)
        require(code+data+providers+missing == images[name]['normal'], 'unaccounted normal imports')
        images[name]['normal_links'] = dict(code=code, data=data, providers=providers,
                                            missing=missing, first=first)
    return dict(release=signed['release'], signature=signed['signature'],
                installer_sha512=prepare.SHA512, primary_fingerprint=prepare.PRIMARY,
                signing_subkey=prepare.SIGNER, core_manifest_sha256=prepare.TREE,
                kernel_sha256=hashlib.sha256(kernel).hexdigest(), images=images)


def source_line(name, facts):
    return f'KWIN-FF: source {name} bytes={facts["bytes"]} sha256={facts["sha256"]}'


def pe_line(name, facts):
    return (f'KWIN-FF: pe {name} image={facts["image_bytes"]} base={facts["staged_base"]:x} '
            f'entry={facts["entry_rva"]:x} dirs={facts["directory_mask"]:x} normal={facts["normal"]} '
            f'delay={facts["delay"]} ordinals={facts["ordinals"]} cfg={facts["cfg_targets"]}')

