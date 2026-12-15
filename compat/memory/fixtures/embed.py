"""Embed the checked, fixed memory fixture as private kernel data."""
from pathlib import Path
import sys
exe = Path(sys.argv[1]).read_bytes()
if not 512 <= len(exe) <= 65536 or exe[:2] != b'MZ':
    raise ValueError('invalid fixture')
dst = Path(sys.argv[2])
dst.parent.mkdir(parents=True, exist_ok=True)
dst.write_text('static const unsigned char memory_test_pe[] = {\n'
               + ''.join('    ' + ''.join('0x%02x,' % ch for ch in exe[i:i+16]) + '\n'
                         for i in range(0, len(exe), 16)) + '};\n')
