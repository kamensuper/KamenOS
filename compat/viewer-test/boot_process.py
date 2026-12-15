#!/usr/bin/env python3
"""Boot M5 in offline QEMU; verify DLL lifetime and real guest memory faults."""
import hashlib
import mmap
import sys
import boot_viewer as viewer
import boot_gui as gui

IMAGES = {
    'MemoryTest.exe': (5120,'61beddb7fbfe1093698d4104b4464f2e7ff4332925d54258fd7ea326485f0ee9'),
    'base.dll': (5632,'95f8d657f72fbf16f7b41b95a95a4ac0f32994bbb8c951452b152325ae4dbdc2'),
    'chain.dll': (4608,'5067aa1b11042171032ebd316793d6370993e99d768841640855794fd361aff2'),
    'reject/chain.dll': (4608,'01131ed25c7347fe61ef9f7977c1dfd15547a97c72c4ddcdee917709b478264b'),
    'life.exe': (4096,'c3b69f818635cda8cd110695345ef16091c0f2f99f212cd7e7d4fcbcbccc7613'),
}
LIFE = [
    'KWIN-LIFE: begin',
    'KWIN-LIFE: dependency pass cpl=3 trace=BCXcb callbacks=4 exe=1 forwarded=1 tls-live=0',
    'KWIN-LIFE: refusal pass cpl=3 trace=BRru callbacks=4 exe=0 forwarded=0 tls-live=0',
    'KWIN-LIFE: repeat pass cpl=3 trace=BCXcb callbacks=4 exe=1 forwarded=1 tls-live=0',
    'KWIN-LIFE: summary pass=3 fail=0',
]
MEM = [
    'KWIN-MEM: first pass cpl=3 rc=0 code=42 vec=128 err=0 cr2=0 mask=f01ff reclaimed=1',
    'KWIN-MEM: readonly pass cpl=3 rc=1 code=0 vec=14 err=7 cr2=40001000 mask=d01ff reclaimed=1',
    'KWIN-MEM: noaccess pass cpl=3 rc=1 code=0 vec=14 err=4 cr2=40001000 mask=d01ff reclaimed=1',
    'KWIN-MEM: decommit pass cpl=3 rc=1 code=0 vec=14 err=4 cr2=40001000 mask=f01ff reclaimed=1',
    'KWIN-MEM: release pass cpl=3 rc=1 code=0 vec=14 err=4 cr2=40001000 mask=f01ff reclaimed=1',
    'KWIN-MEM: repeat pass cpl=3 rc=0 code=42 vec=128 err=0 cr2=0 mask=f01ff reclaimed=1',
    'KWIN-MEM: summary pass=6 fail=0',
]

def extra_inventory(iso):
    found = {}
    with iso.open('rb') as f, mmap.mmap(f.fileno(),0, access=mmap.ACCESS_READ) as disc:
        off = disc.find(b'MZ')
        while off>=0 and len(found)<len(IMAGES):
            for name,(size,sha) in IMAGES.items():
                if name not in found and hashlib.sha256(disc[off:off+size]).hexdigest()==sha:
                    found[name]=dict(bytes=size, sha256=sha, offset_in_iso=off)
            off=disc.find(b'MZ',off+2)
    gui.require(set(found)==set(IMAGES),'one or more vetted process service fixtures are missing')
    return found

def checks(raw, entry, uefi):
    lines = [gui.TIMESTAMP.sub('', gui.OVMF.sub('', line))
             for line in raw.decode('utf-8','replace').splitlines()]
    chain = [s for s in lines if s.startswith(('KWIN-LIFE:', 'KWIN-MEM:'))]
    if entry not in (1,3):
        gui.require(not chain, 'unexpected process services diagnostics')
        return viewer.serial_checks(raw,entry,uefi)
    gui.require(chain==LIFE+MEM,'incomplete, failed or unexpected process services diagnostics: '+repr(chain))
    gui.require(lines.index(gui.DLL_LINES[-1])<lines.index(LIFE[0])<lines.index(MEM[0])<
                next(i for i,s in enumerate(lines) if s.startswith('desktop: started at ')),
                'process services ran out of order')
    command = viewer.TOKENS[entry].replace('kwin-dll','kwin-dll kwin-life kwin-memory')
    gui.require([s for s in lines if s.startswith('cmdline:')]==['cmdline: "'+command+'"'],
                'wrong process services boot entry')
    normalized = [line.replace('kwin-dll kwin-life kwin-memory','kwin-dll') if line.startswith('cmdline:') else line
                  for line in lines if not line.startswith(('KWIN-LIFE:', 'KWIN-MEM:'))]
    report=viewer.serial_checks(('\n'.join(normalized)+'\n').encode(),entry,uefi)
    report['lifecycle_services']=LIFE
    report['memory_services']=MEM
    return report

def run(opts, report):
    boot=viewer.Boot(opts,report)
    try:
        report.update(menu_entry=opts.entry, mode=('process-viewer' if opts.entry==1 else
                      'process-only' if opts.entry==3 else viewer.NAMES[opts.entry]),
                      images=viewer.inventory(boot.iso, opts.viewer, opts.signal))
        report['images'].update(extra_inventory(boot.iso))
        boot.launch()
        boot.choose(opts.entry)
        if opts.entry in (1,4):
            boot.viewer()
        elif opts.entry==5:
            boot.signal(1)
        filters={1:['kwin-life','kwin-mem','kwin-gui'],2:['desktop'],
                 3:['kwin-life','kwin-mem'],4:['kwin-gui'],5:['kwin-gui']}
        boot.shutdown(filters[opts.entry])
        report['checks']=checks(boot.serial.read_bytes(),opts.entry,opts.uefi)
        report['passed']=True
    finally:
        boot.close()

if __name__=='__main__':
    cli=viewer.parser_for(__doc__)
    cli.add_argument('--entry', type=int, choices=tuple(viewer.NAMES), default=1)
    sys.exit(viewer.execute(cli,run))
