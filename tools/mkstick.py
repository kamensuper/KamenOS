"""Create a paired FAT32 boot partition and checkpointed KamenOS root disk."""
import os, struct, subprocess, sys, tempfile, zlib
from pathlib import Path

MIB = 1 << 20
BOOT = 128
PAGE = 4096

def run(*args):
    subprocess.run(args, check=True)

def partition(active, kind, start, length):
    chs = b'\xfe\xff\xff'
    return struct.pack('<B3sB3sII', active, chs, kind, chs, start * 2048, length * 2048)

def checksum(page):
    return zlib.crc32(page) & 0x7fffffff

def initialize(f, root, marker, size):
    # See kernel/store.c. Initially all pages refer to bank zero.
    count = size * MIB // PAGE
    pages = (count + 1023) // 1024
    table = bytearray(pages * PAGE)
    f.seek((BOOT + 2) * MIB)
    with root.open('rb') as source:
        for i in range(count):
            data = source.read(PAGE)
            if len(data) != PAGE:
                raise ValueError('Short root disk')
            struct.pack_into('<I', table, i * 4, checksum(data))
            if data == bytes(PAGE):
                f.seek(PAGE, 1)
            else:
                f.write(data)
    header = bytearray(PAGE)
    struct.pack_into('<32sQII', header, 0, marker, 1, count, pages)
    for i in range(pages):
        struct.pack_into('<I', header, 48 + 4 * i, checksum(table[i*PAGE:(i+1)*PAGE]))
    struct.pack_into('<I', header, PAGE - 4, zlib.crc32(header[:-4]))
    f.seek(BOOT * MIB)
    f.write(header)
    f.write(table)

def build(out, mib, tmp):
    if not 192 <= mib <= 2170 or mib % 2:
        sys.exit('Specify an even image size from 192 to 2170 MiB')
    size = (mib - BOOT - 2) // 2
    marker = struct.pack('<8s16sII', b'KAMUSB01', os.urandom(16), BOOT * 2048, (mib - BOOT) * 2048)
    img, root = tmp / 'usb.img', tmp / 'volume.img'
    # Firmware reads this entire file even when the persistent volume is healthy.
    run('build/mkfs', tmp / 'rootfs.img', '20', 'rootfs', 'kamenos-live')
    run('build/mkfs', root, str(size), 'rootfs', 'kamenos-usb')
    with img.open('xb') as f:
        f.truncate(mib * MIB)
        f.seek(440); f.write(marker[8:12]); f.seek(446)
        f.write(partition(0x80, 0x0c, 1, BOOT - 1))
        f.write(partition(0, 0xda, BOOT, mib - BOOT))
        f.seek(510); f.write(b'\x55\xaa')
        initialize(f, root, marker, size)
    (tmp / 'store.id').write_bytes(marker)
    config = Path('limine.conf').read_text()
    seed = 'module_path: boot():/boot/rootfs.img'
    if seed not in config:
        sys.exit('No root module in limine.conf')
    config = config.replace(seed, seed + '\n    module_path: boot():/boot/store.id')
    config += '\n/KamenOS (live session, ignore USB data)\n    protocol: limine\n    path: boot():/boot/kamenos.elf\n    ' + seed + '\n'
    (tmp / 'limine.conf').write_text(config)
    fat = ('-i', f'{img}@@{MIB}')
    os.environ['MTOOLS_SKIP_CHECK'] = '1'
    run('mformat', *fat, '-F', '-T', str((BOOT - 1) * 2048), '-H', '2048', '-h', '64', '-s', '32', '-v', 'KAMENOS', '::')
    run('mmd', *fat, '::/boot', '::/boot/limine', '::/EFI', '::/EFI/BOOT')
    run('mcopy', *fat, 'build/kamenos.elf', tmp / 'rootfs.img', tmp / 'store.id', '::/boot/')
    run('mcopy', *fat, tmp / 'limine.conf', 'limine/limine-bios.sys', '::/boot/limine/')
    run('mcopy', *fat, 'limine/BOOTX64.EFI', 'limine/BOOTIA32.EFI', '::/EFI/BOOT/')
    run('./limine/limine', 'bios-install', img)
    os.link(img, out)  # never replace a disk containing a previous session
    print(f'{out}: {mib} MiB, BIOS + UEFI, {size} MiB persistent root')

if __name__ == '__main__':
    out = Path(sys.argv[1]).absolute()
    if out.exists() or out.is_symlink():
        sys.exit(f'{out} already exists. Choose a new image filename.')
    with tempfile.TemporaryDirectory(dir=out.parent) as work:
        build(out, int(sys.argv[2]), Path(work))
