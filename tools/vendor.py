"""Fetch pinned, hash-checked source dependencies. Only needed to recreate vendor/."""
import hashlib
import os
from pathlib import Path
import subprocess
import tarfile
import tempfile

github = 'https://codeload.github.com/'
packages = {
    'lwip': (github + 'lwip-tcpip/lwip/tar.gz/009c2256469004009488b3385ba269461e8eb616',
             '8dba54ed8e0bd46589956dadbaa262fc5d13b2a2d301b952165469a70ebc780b',
             ('src/core/', 'src/include/', 'src/netif/ethernet.c', 'COPYING')),
    'tinygl': (github + 'C-Chads/tinygl/tar.gz/36a7987e7bebfda19615ea33341b1cc0ff9c3b13',
               'b33806ceee49a0ef75f3ec7672b81db932c49aad39ed59de539c6ff672f5b0ac',
               ('include/', 'src/', 'LIC')),
    'stb': (github + 'nothings/stb/tar.gz/21866938dc8288aec83f31bb02e655a0d3847cd7',
            '53acae7521c3456309e5ca44a738819040e2c458b1a8e808d2950abbea5e146c',
            ('stb_image.h', 'LICENSE')),
    'bearssl': ('https://bearssl.org/bearssl-0.6.tar.gz',
                '6705bba1714961b41a728dfc5debbe348d2966c117649392f8c8139efc83ff14',
                ('inc/', 'src/', 'LICENSE', 'tools/', 'Makefile', 'conf/', 'mk/')),
    'certifi': (github + 'certifi/python-certifi/tar.gz/bf6a4859116b0cba96673893e394298bbe529b1f',
                'fc1553e790ab2d2b7eb1f6c469f4446b1f0bf9c832483225f3a56a222bd72e79',
                ('certifi/cacert.pem', 'LICENSE')),
}
base = Path(__file__).resolve().parents[1] / 'vendor'
cache = Path(os.getenv('KAMENOS_CACHE', base.parent / 'build' / 'downloads'))
cache.mkdir(parents=True, exist_ok=True)
base.mkdir(exist_ok=True)
for pkg, (url, digest, prefixes) in packages.items():
    dest = base / pkg
    if dest.exists():
        if (dest / '.source').read_text().strip() != digest:
            raise SystemExit(f'Unexpected version of {dest}')
        continue
    archive = cache / (pkg + '.tar.gz')
    if not archive.exists():
        subprocess.run(['curl', '-fsSL', '--retry', '3', '--remove-on-error', url, '-o', archive], check=True)
    if hashlib.sha256(archive.read_bytes()).hexdigest() != digest:
        raise SystemExit(f'Hash mismatch: {archive}')
    with tempfile.TemporaryDirectory(dir=base) as work, tarfile.open(archive) as tar:
        for member in tar:
            name = member.name.partition('/')[2]
            if not member.isfile() or not name.startswith(prefixes) or '..' in Path(name).parts or name.startswith('/'):
                continue
            path = Path(work) / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(tar.extractfile(member).read())
        (Path(work) / '.source').write_text(digest + '\n')
        Path(work).rename(dest)
    print('Installed', pkg, digest[:12])
