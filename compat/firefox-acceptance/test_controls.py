#!/usr/bin/env python3
"""Replay an authentic Firefox-only boot and test rejection of changed evidence.

The mutations are made in memory. The original guest, release and evidence
are never modified. Exit status 0 means these negative tests behaved as
expected. It never indicates an executing Firefox process.
"""
import argparse
import json
from pathlib import Path
import sys
import subprocess
import boot_firefox as boot
import identity
import prepare
from prepare import require


def tests(iso, directory, source, inputs, firmware, seeded):
    recorded = json.loads((directory/'firefox.json').read_text())
    actual = boot.replay(iso, directory, source, firmware, seeded)
    require(recorded == actual and recorded['firefox_running'] is False,
            'the original evidence does not replay as an expected stop')
    raw = (directory/'serial.log').read_bytes()
    cpu = (directory/'entry.log').read_bytes()
    images = source['images']
    closure = len(images) == 5
    results = []

    def reject(label, fn, *args):
        try:
            fn(*args)
        except (ValueError, RuntimeError):
            results.append(label)
            return
        raise RuntimeError('accepted invalid evidence: '+label)

    def wrong(one, two):
        require(one in raw, 'mutation input absent: '+one.decode())
        reject(one.decode(), boot.check_log, raw.replace(one, two, 1), firmware, images, seeded)

    for one, two in [
            (b'kwin-firefox',b'kwin-gui'),
            (b'KWIN: marker pass cpl=3',b'KWIN: marker pass cpl=0'),
            (b'KWIN: protections pass=2 fail=0',b'KWIN: protections pass=1 fail=1'),
            (b'KWIN-FF: source firefox.exe',b'KWIN-FF: source fake.exe'),
            (b'1081984 sha256=',b'1081985 sha256='),
            (b'entry=3aeb0',b'entry=3aeb1'),
            (b'normal=324 delay=78 ordinals=5',b'normal=323 delay=79 ordinals=5'),
            (b'cfg=303',b'cfg=0'),
            (("first="+images['firefox.exe']['normal_links']['first']).encode(),b'first=unverified.dll!Unknown'),
            (b'entered=0',b'entered=1'),
            (b'published=0',b'published=1'),
            (b'reclaimed=1',b'reclaimed=0'),
            (b'from ram0',b'from disk'),
            (boot.SHUTDOWN.encode(),b'unverified: shutdown')]:
        wrong(one,two)
    if closure:
        leaf_count=images['vcruntime140.dll']['normal_links']['providers']
        wrong(f'typed={leaf_count}/35'.encode(),b'typed=36/35')
        wrong(f"private-iat={35 if leaf_count==35 else 0}".encode(),b'private-iat=34')
        for one,two in [
                (b'leaf=3 dir64=196',b'leaf=2 dir64=196'),
                (b'dir64=196 defaults=3',b'dir64=195 defaults=3'),
                (b'defaults=3 eh=15',b'defaults=0 eh=15'),
                (b'defaults=3 eh=15',b'defaults=3 eh=0'),
                (b'base=181000000',b'base=180000000'),
                (b'code=86 data=2',b'code=88 data=0'),
                (b'guard targets=1311',b'guard targets=1310'),
                (b'override-pending=4',b'override-pending=0'),
                (b'fid-denied=6',b'fid-denied=5'),
                (b'export-denied=865',b'export-denied=866'),
                (b'enforcement=0',b'enforcement=1')]:
            wrong(one,two)
        if seeded:
            wrong(b'negative=4452',b'negative=4451')
            wrong(b'live=0',b'live=1')
            wrong(b'dispatch=1311',b'dispatch=1310')
            wrong(b'order=3,4,2,1', b'order=4,3,2,1')
            wrong(b'edges=10', b'edges=9')
            wrong(b'tls=2', b'tls=0')
            wrong(b'callbacks=3', b'callbacks=4')
            wrong(b'steps=8', b'steps=7')
            wrong(b'iat-ro=5', b'iat-ro=4')
            wrong(b'active=0', b'active=1')
            wrong(b'cfg-control cpl=3', b'cfg-control cpl=0')
            wrong(b'provider=1', b'provider=0')
            wrong(b'deny=4 pe=0', b'deny=3 pe=0')
            wrong(b' pe=0', b' pe=1')
        reject('wrong CPU profile',boot.check_log,raw,firmware,images,not seeded)
    reject('wrong firmware',boot.check_log,raw,'bios' if firmware=='uefi' else 'uefi',images,seeded)
    first,second,_,*rest = [line for line in raw.splitlines(keepends=True) if b'KWIN-FF:' in line]
    require(first+second in raw,'source rows not adjacent')
    for label, blob in [
            ('extra execution claim',raw+b'\r\nKWIN-FF: Firefox running\r\n'),
            ('duplicate image',raw.replace(first,first+first)),
            ('missing source',raw.replace(second,b'')),
            ('misordered source',raw.replace(first+second,second+first)),
            ('missing terminal result',raw.replace(rest[-1],b''))]:
        reject(label,boot.check_log,blob,firmware,images,seeded)
    def check_cpu(blob, closure):
        return boot.observed_trace(blob, closure, seeded)

    first_rip = b'RIP=0000000000401000'
    require(first_rip in cpu,'missing calibration RIP')
    for label, blob in [
            ('empty trace',b''),
            ('translation only', b'\n'.join(line for line in cpu.splitlines() if not line.startswith(b'RIP='))),
            ('missing fault calibration',cpu.replace(b'0f 0b ',b'90 90 ')),
            ('wrong privilege',cpu.replace(b'CPL=3',b'CPL=0',1)),
            ('missing control state',cpu.replace(b'CR3=',b'NO3=',1)),
            ('unexplained translation',cpu+b'\n0x14003aeb0: 48 83 ec 28\n')]:
        reject(label,check_cpu,blob,closure)
    if closure:
        reject('closed frame dispatched', check_cpu, cpu+b'\n0x60006000: 48 89 c0\n',True)
        reject('altered guard translation', check_cpu, cpu+b'\n0x60007000: 50 b8 10 04 00 00\n',True)
        reject('reversed control policy',boot.observed_trace,cpu,True,not seeded)
        if seeded:
            for label, good, bad in [
                ('wrong returned process ID', b'RAX=00000000000003e9', b'RAX=00000000000003e8'),
                ('wrong gate entry', b'RIP=0000000060007000', b'RIP=0000000060007001'),
                ('wrong control TEB', b'GS =001b 0000000050000000', b'GS =001b 0000000050001000'),
                ('missing control provider', b'RIP=0000000060001800', b'RIP=0000000060001810'),
                ('wrong provider instruction', b'b8 00 02 00 00', b'b8 01 02 00 00'),
            ]:
                require(good in cpu, 'missing trace mutation input: '+label)
                reject(label,check_cpu,cpu.replace(good,bad,1),True)
        reject('non-entry browser code translated', check_cpu,
               cpu+b'\n0x1800138d0: 48 89 c0\n',True)
    for name, info in images.items():
        rip = info['staged_base']+info['entry_rva']
        intervals = [tuple(int(h,16) for h in rule.split('..'))
                     for rule in recorded['trace']['address_filter'].split(',')]
        begin = info['staged_base'] if closure else rip
        end = begin+info['image_bytes']-1 if closure else rip
        require(any(lo<=begin<=end<=hi for lo,hi in intervals), 'incomplete trace coverage')
        reject(name+' contradictory entry',check_cpu,
               cpu.replace(first_rip,f'RIP={rip:016x}'.encode(),1),closure)
        buf = bytearray((inputs/name).read_bytes())
        buf[info['entry_file_offset']] ^= 1
        reject(name+' modified entry',prepare.describe,name,buf)
    manifest = json.loads((inputs/'inputs.json').read_text())
    manifest['core_files']['xul.dll'] = '0'*64
    reject('changed core manifest',prepare.verify_tree,manifest['core_files'])
    reject('wrong input profile',prepare.verify_prepared,inputs,not closure)
    reject('omitted signer',prepare.verify_status,'')
    return dict(iso_sha256=actual['iso_sha256'],firmware=firmware,
                stage=actual['stop'], rejected=len(results), cases=results,
                firefox_running=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('iso',type=Path)
    parser.add_argument('out',type=Path)
    parser.add_argument('--release',type=Path,required=True)
    parser.add_argument('--inputs',type=Path,required=True)
    parser.add_argument('--launcher-closure',action='store_true')
    parser.add_argument('--uefi',action='store_true')
    parser.add_argument('--rdrand',action='store_true')
    opts = parser.parse_args()
    prepare.verify_signed(opts.release)
    source = identity.inside(opts.iso,opts.inputs,opts.launcher_closure)
    result = tests(opts.iso,opts.out,source,opts.inputs,'uefi' if opts.uefi else 'bios',opts.rdrand)
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == '__main__':
    try:
        main()
    except (OSError, KeyError, TypeError, ValueError, RuntimeError, subprocess.SubprocessError) as err:
        sys.exit('Firefox controls rejected: '+str(err))
