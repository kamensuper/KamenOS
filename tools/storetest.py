"""Exercise the exact partition builder and kernel format together, without a device."""
import struct, subprocess, tempfile
from pathlib import Path
from mkstick import BOOT, MIB, initialize, partition

with tempfile.TemporaryDirectory(dir='build') as tmp:
    root = Path(tmp) / 'fs'
    empty = Path(tmp) / 'empty'
    empty.mkdir()
    subprocess.run(['build/mkfs', root, '2', empty, 'kamenos-usb'], check=True)
    marker = struct.pack('<8s16sII', b'KAMUSB01', bytes(range(16)), BOOT * 2048, 6 * 2048)
    mbr = bytes(446) + partition(128, 12, 1, BOOT - 1) + partition(0, 0xda, BOOT, 6) + bytes(32) + b'\x55\xaa'
    with tempfile.TemporaryFile(dir=tmp) as f:
        f.truncate((BOOT + 6) * MIB)
        initialize(f, root, marker, 2)
        f.seek(BOOT * MIB - 544); f.write(mbr + marker); f.seek(BOOT * MIB - 544)
        subprocess.run(['build/storetest'], stdin=f, check=True)
