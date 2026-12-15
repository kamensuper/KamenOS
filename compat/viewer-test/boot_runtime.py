#!/usr/bin/env python3
"""Boot M6, verifying static PE TLS and two genuinely scheduled Win64 threads."""
import hashlib
import mmap
import re
import sys
import boot_process as process
import boot_viewer as viewer
import boot_gui as gui

IMAGES = {
    'store.dll': (6656,'e410f8dd4de70cbe964153a5ef1038224a0c4df8c8023ee1aa4a68fde795b164'),
    'reject/store.dll': (6656,'6cd5e8cb97fe11979e8b3c786a9eadf3be9c1ec8f41b33885a005d017390f5e5'),
    'thread_store.exe': (5632,'68c2ab4fcfd7a86460830a83e3b84a888e9bb65f0f1e475f24f345529cdbc728'),
    'Relay.exe': (4096,'118fe4d9dc835ab3e7ed9c95ac1aa9eeed43dc07c944df3a1006c4625b757a15'),
}
TLS = [
    'KWIN-TLS: begin',
    'KWIN-TLS: template pass cpl=3 trace=ABDEXabde static=2 callbacks=6 dll=2 exe=1 dynamic-live=0',
    'KWIN-TLS: refusal pass cpl=3 trace=ABRabr static=2 callbacks=4 dll=2 exe=0 dynamic-live=0',
    'KWIN-TLS: repeat pass cpl=3 trace=ABDEXabde static=2 callbacks=6 dll=2 exe=1 dynamic-live=0',
    'KWIN-TLS: summary pass=3 fail=0',
]
PTRN = re.compile(
    r'KWIN-THREAD: ([a-z-]+) pass cpl=3 rc=(\d+) code=(\d+) vec=(\d+) err=([\da-f]+) '
    r'cr2=([\da-f]+) rip=([\da-f]+) calls=([1-9]\d*) reclaimed=1')
STATS = re.compile(
    r'KWIN-THREAD-STATS: ([a-z-]+) switches=(\d+) timer=(\d+) waits=(\d+) wakes=(\d+) '
    r'expired=(\d+) signals=(\d+) worker=(\d+) handles=(\d+) stale=(\d+) denied=(\d+)')
CASES = ('first','bad-handles','guard','watchdog','repeat')

def runtime_inventory(iso):
    found={}
    with iso.open('rb') as f, mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ) as disc:
        off=disc.find(b'MZ')
        while off>=0 and len(found)<len(IMAGES):
            for name,(size,sha) in IMAGES.items():
                if name not in found and hashlib.sha256(disc[off:off+size]).hexdigest()==sha:
                    found[name]=dict(bytes=size,sha256=sha,offset_in_iso=off)
            off=disc.find(b'MZ',off+2)
    gui.require(set(found)==set(IMAGES),'static TLS or Relay release binary not embedded')
    return found

def checks(raw,entry,uefi):
    lines=[gui.TIMESTAMP.sub('',gui.OVMF.sub('',s)) for s in raw.decode('utf-8','replace').splitlines()]
    is_runtime=lambda line: line.startswith(('KWIN-TLS:','KWIN-THREAD:','KWIN-THREAD-STATS:'))
    tls=[s for s in lines if s.startswith('KWIN-TLS:')]
    threads=[s for s in lines if s.startswith(('KWIN-THREAD:','KWIN-THREAD-STATS:'))]
    if entry not in (1,3):
        gui.require(not tls and not threads,'runtime lab code activated in wrong menu')
        return process.checks(raw,entry,uefi)
    gui.require(tls==TLS,'missing or changed static TLS proof')
    gui.require(len(threads)==11 and threads[-1]=='KWIN-THREAD: summary pass=5 fail=0','wrong thread suite')
    suites={}
    for i, name in enumerate(CASES):
        case=PTRN.fullmatch(threads[i*2])
        stats=STATS.fullmatch(threads[i*2+1])
        gui.require(case and stats and case[1]==stats[1]==name,'case order or guest result not verified: '+name)
        rc,code,vec=map(int,case.group(2,3,4))
        err,cr2=map(lambda x:int(x,16),case.group(5,6))
        switches,timer,waits,wakes,expired,signals,worker,handles,stale,denied=map(int,stats.groups()[1:])
        if name in ('first','repeat'):
            gui.require((rc,code,vec,err,cr2)==(0,42,128,0,0),'thread program did not exit 42')
            gui.require(switches>=40 and timer>=10 and waits>=34 and wakes==signals==33 and
                        expired>=1 and (worker,handles,stale,denied)==(73,0,0,0),'no real preemption or orderly event handoff')
        elif name=='bad-handles':
            gui.require((rc,code,vec,err,cr2)==(0,42,128,0,0) and handles==0 and stale>=3 and denied>=1,
                        'bad handles or NX thread start not rejected')
        elif name=='guard':
            gui.require((rc,code,vec,err,cr2)==(1,0,14,6,0x6efeffff) and switches>=1,'stack guard not enforced')
        elif name=='watchdog':
            gui.require((rc,code,vec,err,cr2)==(3,0,32,0,0) and switches>=1,'CPU watchdog not enforced')
        suites[name]=dict(switches=switches,timer=timer,waits=waits,signals=signals,
                          exit_code=code,worker=worker,vector=vec,reclaimed=True)
    gui.require(lines.index(process.LIFE[-1])<lines.index(TLS[0])<lines.index(TLS[-1])<
                lines.index(process.MEM[0])<lines.index(process.MEM[-1])<lines.index(threads[0])<
                lines.index(threads[-1])<next(i for i,s in enumerate(lines) if s.startswith('desktop: started at ')),
                'runtime order does not match release gates')
    command=viewer.TOKENS[entry].replace('kwin-dll','kwin-dll kwin-life kwin-tls kwin-memory kwin-threads')
    gui.require([s for s in lines if s.startswith('cmdline:')]==['cmdline: "'+command+'"'],'wrong menu tokens')
    normalized=[s.replace('kwin-life kwin-tls kwin-memory kwin-threads',
                          'kwin-life kwin-memory') if s.startswith('cmdline:') else s
                for s in lines if not is_runtime(s)]
    report=process.checks(('\n'.join(normalized)+'\n').encode(),entry,uefi)
    report.update(static_tls=tls, threads=suites)
    return report

def run(opts,report):
    boot=viewer.Boot(opts,report)
    try:
        report.update(menu_entry=opts.entry,mode=('runtime-viewer' if opts.entry==1 else
                      'runtime-only' if opts.entry==3 else viewer.NAMES[opts.entry]),
                      images=viewer.inventory(boot.iso,opts.viewer,opts.signal))
        report['images'].update(process.extra_inventory(boot.iso))
        report['images'].update(runtime_inventory(boot.iso))
        boot.launch()
        boot.choose(opts.entry)
        if opts.entry in (1,4):
            boot.viewer()
        elif opts.entry==5:
            boot.signal(1)
        filters={1:['kwin-tls','kwin-thread','kwin-gui'],2:['desktop'],
                 3:['kwin-tls','kwin-thread'],4:['kwin-gui'],5:['kwin-gui']}
        boot.shutdown(filters[opts.entry])
        report['checks']=checks(boot.serial.read_bytes(),opts.entry,opts.uefi)
        report['passed']=True
    finally:
        boot.close()

if __name__=='__main__':
    cli=viewer.parser_for(__doc__)
    cli.add_argument('--entry',type=int,choices=tuple(viewer.NAMES),default=1)
    sys.exit(viewer.execute(cli,run))
