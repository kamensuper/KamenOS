#!/usr/bin/env python3
"""Stage unmodified Firefox 157.0 Windows binaries for a local KamenOS attempt.

python3 prepare.py --release DIR --output FRESH_DIR [--seven-zip 7zz] [--launcher-closure]
Default: firefox.exe + mozglue.dll. The closure also includes their three
bundled Microsoft runtime DLLs (normal imports only, not all browser DLLs).
DIR holds Mozilla KEY, SHA512SUMS, SHA512SUMS.asc and installer.exe. An existing
core/ under DIR is optional. No download, installation, or host PE execution.
The OpenPGP check authenticates Mozilla's release checksums, not Authenticode.
Verification of the inputs alone never demonstrates browser execution.
"""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import stat
import struct
import subprocess
import sys
import tempfile

PRIMARY = '14F26682D0916CDD81E37B6D61B7B526D98F0353'
SIGNER = '827E658608679618CD349F93678E455D76767AA3'
INSTALLER = 'win64/en-US/Firefox Setup 157.0.exe'
SHA512 = ('8b3517df9d9e55a00aca4aa04023558030c8c8704d8aa0bd684607c19c49302e'
          'd778ee9d34d4b6e7fba3e6854df5c006bcec79c2ab8c024dc1cda8c36c85204a')
TREE = '5f6e702d9a7ae48277aa3b39d050768913a9903e7f39f0c387e88fea07133816'
TARGETS = {
    'firefox.exe': (1081984, '6a6175344a8cb4215d3c5202f718531adc0c13828e36f47a13a934cee61c0c7b'),
    'mozglue.dll': (736384, 'b70e0997bd8e7ea3e5caf90c84e33c07272e1ee11dba21ab16b596111019b2c4')}
LAUNCHER_CLOSURE = {
    **TARGETS,
    'msvcp140.dll': (643512, '7c26614e1d733892c2deac7e245ce115504b1d80592dd0a01b08e3e5a55f89ca'),
    'vcruntime140.dll': (178616, 'd1f4225df2cd877dbf130d5668a021dce3f94118455ff5ec952061c30afc9ce7'),
    'vcruntime140_1.dll': (50112, 'a7146c08f89fe5b04541ab507cdb59ff7b44534d4ba3c668a426c6450a03434e')}
XUL = 'f03eff796427769e02711488eae56fb7fd45a82f408ac84ef013ff79f9f19a17'


def require(valid, why):
    if not valid:
        raise ValueError(why)


def regular(path, cap):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_size <= cap, 'unexpected file: '+path.name)
    return info


def digest(path, algorithm='sha256'):
    h = hashlib.new(algorithm)
    with path.open('rb') as f:
        for b in iter(lambda: f.read(1024*1024), b''):
            h.update(b)
    return h.hexdigest()


def verify_status(status):
    tokens = [s.split()[1:] for s in status.splitlines() if s.startswith('[GNUPG:] ')]
    valid = [row for row in tokens if row and row[0] == 'VALIDSIG']
    bad = {'BADSIG', 'ERRSIG', 'NODATA', 'EXPSIG', 'EXPKEYSIG', 'REVKEYSIG', 'NO_PUBKEY'}
    require(len(valid) == 1 and len(valid[0]) == 11 and valid[0][1] == SIGNER and
            valid[0][-1] == PRIMARY and valid[0][8] == '10' and not any(
                row and row[0] in bad for row in tokens), 'wrong or invalid Mozilla release signature')


def verify_signed(release):
    require(not release.is_symlink() and release.is_dir(), 'expected an ordinary release directory')
    for name, cap in (('KEY', 262144), ('SHA512SUMS', 4194304),
                      ('SHA512SUMS.asc', 65536), ('installer.exe', 134217728)):
        regular(release / name, cap)
    with tempfile.TemporaryDirectory(prefix='kwin-verify-') as td:
        d = Path(td)
        for name in ('KEY', 'SHA512SUMS', 'SHA512SUMS.asc'):
            (d / name).write_bytes((release / name).read_bytes())
        key = d / 'release.gpg'
        common = ['gpg', '--no-options', '--homedir', td, '--batch', '--disable-dirmngr',
                  '--no-auto-key-retrieve', '--no-autostart']
        subprocess.run([*common, '--dearmor', '--output', key, d/'KEY'], check=True,
                       capture_output=True, timeout=30)
        status = subprocess.run([*common, '--no-default-keyring', '--keyring', key, '--status-fd', '1',
                                 '--verify', d/'SHA512SUMS.asc', d/'SHA512SUMS'], check=True,
                                capture_output=True, text=True, timeout=30).stdout
        verify_status(status)
        sums = (d/'SHA512SUMS').read_text(encoding='utf-8')
        matches = [line for line in sums.splitlines() if line.endswith('  '+INSTALLER)]
        require(matches == [SHA512+'  '+INSTALLER], 'ambiguous or incorrect signed release checksum')
    require(digest(release/'installer.exe', 'sha512') == SHA512, 'installer SHA-512 does not match')


def authenticate(core):
    require(not core.is_symlink() and core.is_dir(), 'expected a Firefox core/ directory')
    files = {}
    for p in core.rglob('*'):
        require(not p.is_symlink(), 'unexpected link in Firefox distribution')
        if not p.is_dir():
            regular(p, 256*1024*1024)
            files[p.relative_to(core).as_posix()] = digest(p)
            require(len(files) <= 73, 'extra distribution file')
    verify_tree(files)
    return files


def verify_tree(files):
    listing = ''.join(f'{h}  {n}\n' for n,h in sorted(files.items()))
    require(len(files) == 73 and hashlib.sha256(listing.encode()).hexdigest() == TREE and
            files['xul.dll'] == XUL and all(files[n] == h for n,(_,h) in LAUNCHER_CLOSURE.items()),
            'not the pinned 73-file Firefox core tree')


def describe(name, data):
    n, h = LAUNCHER_CLOSURE[name]
    require(len(data) == n and hashlib.sha256(data).hexdigest() == h, 'modified '+name)
    pe = struct.unpack_from('<I', data, 60)[0]
    opt = pe+24
    require(data[:2] == b'MZ' and data[pe:pe+6] == b'PE\x00\x00\x64\x86' and
            struct.unpack_from('<H', data, opt)[0] == 0x20b, 'not AMD64 PE32+')
    rva = struct.unpack_from('<I', data, opt+16)[0]
    base = struct.unpack_from('<Q', data, opt+24)[0]
    image_size = struct.unpack_from('<I', data, opt+56)[0]
    count = struct.unpack_from('<H', data, pe+6)[0]
    sections = opt + struct.unpack_from('<H', data, pe+20)[0]
    candidates = []
    for i in range(count):
        vaddr, size, offset = struct.unpack_from('<III', data, sections + i*40 + 12)
        flags = struct.unpack_from('<I', data, sections + i*40 + 36)[0]
        if vaddr <= rva < vaddr + size and flags & 0x20000000:
            candidates.append(offset + rva-vaddr)
    require(len(candidates) == 1 and candidates[0]+16 <= n, 'entrypoint not in executable section')
    start = candidates[0]
    return dict(bytes=n, sha256=h, image_base=base, image_bytes=image_size, entry_rva=rva,
                entry_file_offset=start, entry_prefix_hex=data[start:start+16].hex())


def manifest(files, images):
    return dict(schema=1, release='Firefox 157.0 win64 en-US', installer_path=INSTALLER,
                installer_sha512=SHA512, primary_fingerprint=PRIMARY, signing_subkey=SIGNER,
                signature='OpenPGP signature on Mozilla SHA512SUMS, not an Authenticode check',
                core_manifest_sha256=TREE, core_files=files, images=images,
                runtime='not assessed; input authentication only')


def verify_prepared(directory, launcher_closure=False):
    targets = LAUNCHER_CLOSURE if launcher_closure else TARGETS
    require(directory.is_dir() and not directory.is_symlink(), 'missing prepared directory')
    require(set(p.name for p in directory.iterdir()) == set(targets) | {'inputs.json'},
            'unexpected prepared files')
    for name in (*targets, 'inputs.json'):
        info = regular(directory/name, 2*1024*1024)
        require(not info.st_mode & 0o222 and info.st_nlink == 1, 'writable or linked input: '+name)
    data = json.loads((directory/'inputs.json').read_text())
    verify_tree(data['core_files'])
    expected = manifest(data['core_files'], {n:describe(n,(directory/n).read_bytes()) for n in targets})
    require(data == expected, 'wrong prepared input manifest')
    return expected


def prepare(release, output, tool, launcher_closure=False):
    targets = LAUNCHER_CLOSURE if launcher_closure else TARGETS
    require(not output.exists() and not output.is_symlink(), 'choose a fresh output directory')
    verify_signed(release)
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='.kwin-stage-', dir=output.parent) as td:
        d = Path(td)
        # Re-extract the staged PEs from the pinned installer even when the user
        # has an existing tree. They must match both sources and fixed digests.
        core = release/'core'
        supplied = core.exists() or core.is_symlink()
        members = ['core/'+name for name in targets] if supplied else ['core']
        subprocess.run([tool,'x','-bso0','-bsp0','-o'+td, str((release/'installer.exe').resolve()), *members],
                       check=True, capture_output=True, timeout=240)
        require(digest(release/'installer.exe','sha512') == SHA512, 'installer changed during extraction')
        files = authenticate(core if supplied else d/'core')
        stage = d/'inputs'
        stage.mkdir(mode=0o700)
        images = {}
        for name, (size, _) in targets.items():
            src = d/'core'/name
            regular(src, size)
            payload = src.read_bytes()
            images[name] = describe(name, payload)
            (stage/name).write_bytes(payload)
        record = manifest(files, images)
        (stage/'inputs.json').write_text(json.dumps(record, sort_keys=True, indent=2)+'\n')
        for p in stage.iterdir():
            p.chmod(0o444)
        verify_prepared(stage, launcher_closure)
        require(not output.exists() and not output.is_symlink(), 'output already exists')
        stage.rename(output)
        output.chmod(0o555)
    return verify_prepared(output, launcher_closure)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--release', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--seven-zip', default=shutil.which('7zz') or shutil.which('7z'))
    parser.add_argument('--verify-only', action='store_true', help='recheck source signature and prepared files')
    parser.add_argument('--launcher-closure', action='store_true',
                        help='require all five bundled launch-time images, not the initial pair')
    opts = parser.parse_args()
    if opts.verify_only:
        verify_signed(opts.release)
        result = verify_prepared(opts.output, opts.launcher_closure)
    else:
        if not opts.seven_zip:
            parser.error('install 7zz or supply --seven-zip')
        result = prepare(opts.release, opts.output, opts.seven_zip, opts.launcher_closure)
    print(json.dumps({k:v for k,v in result.items() if k != 'core_files'}, indent=2, sort_keys=True))


if __name__ == '__main__':
    try:
        main()
    except (OSError, KeyError, TypeError, ValueError, subprocess.SubprocessError) as err:
        sys.exit('Firefox input verification failed: '+str(err))

