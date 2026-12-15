#!/usr/bin/env python3
"""Verify the project checkpoint. Optionally materialize a fresh, isolated tree."""
from pathlib import Path, PurePosixPath
import argparse, hashlib, json, stat

HERE = Path(__file__).resolve().parent

def require(test, error):
    if not test:
        raise SystemExit(error)

def checked(root, path, digest):
    parts = PurePosixPath(path).parts
    require(parts and not PurePosixPath(path).is_absolute() and '..' not in parts, 'bad member')
    p = root
    for part in parts:
        p = p / part
        require(not p.is_symlink(), 'unexpected link: '+str(p))
    require(p.is_file() and stat.S_ISREG(p.stat().st_mode), 'not a file: '+str(p))
    data = p.read_bytes()
    require(hashlib.sha256(data).hexdigest() == digest, 'changed or wrong file: '+str(p))
    return data

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--base', type=Path, help='KamenOS tree with matching limine/ and vendor/')
    parser.add_argument('--out', type=Path, help='new project root; may not already exist')
    args = parser.parse_args()
    require(not args.out or args.base, '--out requires --base')
    meta = json.loads((HERE/'manifest.json').read_text())
    payload = {name: checked(HERE, name, digest) for name, digest in meta['files'].items()}
    require(all(p.startswith(('source/', 'evidence/')) or p in ('README.txt','stage.py','reproduce.sh') for p in payload), 'unexpected member')
    print('Checkpoint:',meta['label'],len(payload),'files match SHA-256 manifest.')
    report = json.loads(payload['evidence/matrix.json'])
    require(report.get('firefox_running') is False, 'unexpected status')
    require(report['kernel_sha256'] == meta['kernel_sha256'], 'kernel digest mismatch')
    rows = report['cases']
    require(len(rows) == 4 and len({row['directory'] for row in rows}) == 4, 'incomplete matrix')
    for row in rows:
        prefix = 'evidence/'+row['directory']+'/'
        boot = json.loads(payload[prefix+'boot.json'])
        proof = json.loads(payload[prefix+'firefox.json'])
        require(boot['iso_sha256'] == report['iso_sha256'] == proof['iso_sha256'], 'different recorded images')
        require(not proof['firefox_running'] and boot['protections'] and not boot['network'] and not boot['guest_disks'], 'unexpected boot status')
        require(row['serial_sha256'] == meta['files'][prefix+'serial.log'] == boot['serial_sha256'], 'serial record mismatch')
        require(row['cpu_trace_sha256'] == meta['files'][prefix+'entry.log'], 'trace record mismatch')
        require(row['stop'] == proof['stop'], 'different recorded stops')
    print('Recorded evidence:',report['result']+';', report['import_references']['missing'],'unresolved references. No Firefox window.')
    lines=payload['evidence/exe/build.sha256'].decode().splitlines()
    iso_hash,kernel_hash=[line.split()[0] for line in lines]
    for fw in ('bios','uefi'):
        for rng in ('on','off'):
            yes=rng=='on'
            prefix='evidence/exe/exe-'+fw+'-'+rng+'/'
            proof=json.loads(payload[prefix+'application.json'])
            boot=json.loads(payload[prefix+'boot.json'])
            trace=proof['trace']
            require(not any(proof[k] for k in ('firefox_running','browser_window','xul'))
                    and proof['kernel_sha256']==kernel_hash and proof['iso_sha256']==iso_hash
                    and boot['firmware']==proof['firmware']==fw and boot['passed'] and
                    boot['iso_sha256']==iso_hash and boot['qemu_exit']==0 and not boot['network'] and not boot['guest_disks']
                    and proof['boot_sha256']==meta['files'][prefix+'boot.json']
                    and boot['serial_sha256']==proof['serial_sha256']==meta['files'][prefix+'serial.log']
                    and bool(proof['mozglue'])==bool(proof['firefox_exe'])==bool(proof['application_main'])==yes
                    and len(proof['rejected'])>=(40 if yes else 10),'inconsistent executable trial')
            if yes:
                require(trace['cpl']==3 and trace['nx_enabled'] and trace['same_address_space']
                        and trace['primary_teb'] and not trace['entry_returned']
                        and len(trace['executable_tls'])==2 and trace['blocked_op']=='0x3c5'
                        and trace['transitions']==237 and trace['application_main']
                        and trace['application']['argc']==4 and trace['application']['target']=='0x140020e40'
                        and trace['application']['argv_and_envp_checked'] and trace['executable_ranges']['unique_bytes']==8566,
                        'incomplete signed executable startup')
    print('Recorded CPU proof: Firefox.exe entered application main. Stopped at IsWow64Process. No window.')
    if not args.base:
        return
    deps = {}
    for rel, digest in meta['base_inputs'].items():
        require(rel.startswith(('limine/', 'vendor/')), 'unexpected dependency')
        deps[rel] = checked(args.base, rel, digest)
    print('Verified local build dependencies:',len(deps))
    if args.out:
        args.out.mkdir(mode=0o700,parents=False,exist_ok=False)
        files = {path[len('source/'):]:buf for path,buf in payload.items() if path.startswith('source/')}
        require(not files.keys() & deps.keys(),'duplicate file')
        for path, buf in {**files,**deps}.items():
            dest = args.out/path
            dest.parent.mkdir(parents=True,exist_ok=True)
            with dest.open('xb') as f:
                f.write(buf)
            dest.chmod(0o755 if path in meta['executable'] else 0o644)
        print('Staged clean source in',args.out)

if __name__ == '__main__':
    main()
