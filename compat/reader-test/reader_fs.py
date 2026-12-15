#!/usr/bin/env python3
"""Independent, read-only ISO9660 + FalsFS fixture lookup.

Limited to KamenOS xorriso single-extents and short direct-block paths.
Does not mount anything or use strings found by searching for document text.
"""
import hashlib
import mmap
import struct

BLOCK = 4096
SECTOR = 2048
HASHES = {
    'guide.txt': 'fa9843d905b887657989422730db77695874c7fb6e3786a7a18e3de9382ae883',
    'notes.txt': 'fac000601d0fa624bd5498d996327f6008348f57141606cfd559323585399cb0',
}
CONTROL_HASH = '937bfcac5dba59cbd62a3520cf020d635d3e6fc54dd4b339929c73b3ce2d4b43'


def require(valid, why):
    if not valid:
        raise ValueError(why)


def fnv(data):
    h = 2166136261
    for byte in data:
        h = (h ^ byte) * 16777619 & 0xffffffff
    return f'{h:08x}'


def sha(data):
    return hashlib.sha256(data).hexdigest()


def iso_file(disc, leaf):
    """Read primary ISO directory records, returning (byte_offset, size)."""
    def record(at, limit):
        require(at + 34 <= limit and 34 <= disc[at] <= limit - at, 'bad ISO record')
        name_size = disc[at + 32]
        require(0 < name_size <= disc[at] - 33 and not (disc[at+25] & 0x80), 'unsupported ISO name/extent')
        name = disc[at+33:at+33+name_size]
        extent = struct.unpack_from('<I', disc, at+2)[0] * SECTOR
        size = struct.unpack_from('<I', disc, at+10)[0]
        require(extent + size <= len(disc), 'ISO extent outside disc')
        return name, extent, size, bool(disc[at+25] & 2)

    pvd = 16 * SECTOR
    require(disc[pvd:pvd+7] == b'\x01CD001\x01', 'not a KamenOS lab ISO')
    node = record(pvd + 156, len(disc))
    for key in (b'BOOT', leaf):
        _, pos, size, directory = node
        end = pos + size
        require(directory and 0 < size <= 128 * SECTOR, 'unexpected ISO directory')
        matches = []
        while pos < end:
            if disc[pos] == 0:
                pos += SECTOR - pos % SECTOR
                continue
            row = record(pos, end)
            if row[0] == key:
                matches.append(row)
            pos += disc[pos]
        require(len(matches) == 1, 'missing or repeated ISO entry ' + repr(key))
        node = matches[0]
    require(not node[3], 'not a regular ISO file')
    return node[1], node[2]


class RootFS:
    def __init__(self, disc):
        self.disc = disc
        self.base, size = iso_file(disc, b'ROOTFS.IMG;1')
        require(size >= BLOCK * 64, 'rootfs too small')
        (magic, version, block, self.count, self.inodes, bitmap, nb, self.table,
         nt, self.start, free, nfree, self.root) = struct.unpack_from('<8sIIQ6IQ2I', disc, self.base)
        require((magic, version, block) == (b'FALSFS1\0', 1, BLOCK), 'not FalsFS v1')
        require(self.count * BLOCK == size and 2 <= self.inodes <= 262144 and self.root == 1,
                'bad FalsFS size or inode count')
        require(bitmap == 1 and nb == (self.count + 32767)//32768 and self.table == 1 + nb and
                nt == (self.inodes + 31)//32 and self.start == self.table + nt < self.count and
                free <= self.count - self.start and nfree <= self.inodes - 2, 'invalid FalsFS tables')

    def content(self, ino, kind):
        require(0 < ino < self.inodes, 'bad inode number')
        addr = self.base + self.table * BLOCK + ino * 128
        typ, links, _, size = struct.unpack_from('<HHIQ', self.disc, addr)
        require(typ == kind and links >= 1 and 0 < size <= BLOCK * 12, 'unsupported file or directory')
        buf, offsets = b'', []
        for i in range((size + BLOCK - 1) // BLOCK):
            block = struct.unpack_from('<I', self.disc, addr + 32 + 4*i)[0]
            require(self.start <= block < self.count, 'invalid data block')
            require(self.disc[self.base + BLOCK + block//8] & (1 << (block % 8)), 'unallocated block')
            p = self.base + block * BLOCK
            require(p not in offsets, 'duplicate data block')
            offsets.append(p)
            buf += self.disc[p:p + min(size-len(buf), BLOCK)]
        return buf, offsets

    def lookup(self, path):
        parts = path.split('/')
        require(parts[0] == '' and all(part not in ('', '.', '..') for part in parts[1:]), 'bad path')
        ino = self.root
        for index, part in enumerate(parts[1:], 1):
            directory, _ = self.content(ino, 2)
            require(len(directory) % 64 == 0, 'bad folder length')
            hits = []
            for child, kind, n, name in struct.iter_unpack('<IBB58s', directory):
                if child and name[:n] == part.encode('ascii'):
                    require(kind == (1 if index == len(parts)-1 else 2), 'wrong entry type')
                    hits.append(child)
            require(len(hits) == 1, 'missing or repeated path component: ' + part)
            ino = hits[0]
        content, offsets = self.content(ino, 1)
        require(len(offsets) == 1, 'fixture should fit in a single data block')
        return content, dict(inode=ino, bytes=len(content), offset_in_iso=offsets[0],
                             sha256=sha(content), fnv=fnv(content))


def inspect(iso, reader, control=False):
    """Retrieve actual document bytes and kernel from the ISO; forbid baked text."""
    docs, records = {}, {}
    with iso.open('rb') as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as disc:
        fs = RootFS(disc)
        start, size = iso_file(disc, b'KAMENOS.ELF;1')
        require(0 < size <= 64 * 1024 * 1024, 'unexpected kernel size')
        kernel = disc[start:start+size]
        require(kernel.startswith(b'\x7fELF') and reader in kernel, 'Reader is not embedded in kernel')
        for leaf, expected in HASHES.items():
            path = '/usr/share/kwin/' + leaf
            data, record = fs.lookup(path)
            if leaf == 'notes.txt' and control:
                expected = CONTROL_HASH
            require(record['sha256'] == expected, 'wrong document hash: ' + path)
            require(len(data.splitlines()) == 20 and all(c == 10 or 32 <= c <= 126 for c in data),
                    'expected 20 lines of ASCII')
            require(data not in kernel and data.decode('ascii').encode('utf-16-le') not in kernel,
                    'document baked into executable payload')
            docs[leaf], records[path] = data, record
    return docs, records, kernel
