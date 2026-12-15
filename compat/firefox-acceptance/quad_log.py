"""Cross-check boot metadata, exact lifecycle order, guest recovery and controls."""
import re
import boot_firefox as base
from boot_firefox import prepare,serial,require
import quad_trace as trace
from trio_log import boot_record

def events(images,seeded):
    rows=[row for row in base.expected_lines(images,seeded)
          if not row.startswith(('KWIN-FF: startup ','KWIN-FF: guard ','KWIN-FF: STOP '))]
    rows.append(f'KWIN-MOZ: guard targets=1311 entropy={int(seeded)} seeded={int(seeded)}')
    if seeded:
        rows.append('KWIN-MOZ: admitted=3,4,2,1 entries=18201ba60,1830044a0,181060710,180052090,180053640 '
                    'services=410 code=68 data=4 private-iat=482 delay=27 sealed=1 exe=0')
        for action in ('attach','detach'):
            attach=action=='attach'
            for i in ((0,1,2,3,4) if attach else (3,4,2,1,0)):
                number=trace.MODULES[i][0]
                ret=trace.DRIVER+80*i+77
                if i<2:
                    calls,count,cfg=4,3 if attach else 2,0
                elif i==2:
                    calls,count,cfg=trace.trio.CPP_COUNTS[attach]
                elif i==3:
                    calls,count,cfg=1,0,0
                else:
                    calls,count,cfg=trace.MOZ_COUNTS[attach]
                rows.append(f'KWIN-MOZ: {action} index={number} tls={int(i==3)} status=0 cs=23 vector=80 '
                            f'rip={ret:x} result={int(i!=3)} calls={calls} services={count} cfg={cfg} refused=0 ok=1')
        rows.append('KWIN-MOZ: phase=complete attached=0 complete=1 browser=0')
    reason='returned' if seeded else 'cfg-cookie'
    rows.append(f'KWIN-MOZ: STOP stage=runtime-moz reason={reason} complete={int(seeded)} '
                'browser=0 published=0 reclaimed=1')
    return rows

def check_log(raw,fw,rows):
    require(serial.inspect(raw,require_desktop=True,protect=True)['ok'],'failed guest controls')
    lines=[serial.TIMESTAMP.sub('',serial.OVMF.sub('',line.rstrip('\r')))
          for line in raw.decode('utf-8','replace').split('\n')]
    expected_fw='UEFI' if fw=='uefi' else 'legacy BIOS'
    require(any(s.startswith('KamenOS ') and ' starting, firmware: '+expected_fw in s for s in lines),
            'wrong firmware')
    cmd=base.COMMAND.replace('kwin-firefox','kwin-ff-moz')
    observed=[s for s in lines if s.startswith('cmdline:') or 'KWIN' in s]
    require(observed==[cmd,*serial.SUITE,*serial.PROTECTIONS,*rows],'unexpected four-DLL transcript')
    mounts=[i for i,s in enumerate(lines) if s.startswith('falsfs: mounted') and 'from ram0' in s]
    desktops=[i for i,s in enumerate(lines) if serial.DESKTOP.fullmatch(s)]
    require(len(mounts)==len(desktops)==lines.count(base.SHUTDOWN)==1 and
            lines.index(rows[-1])<mounts[0]<desktops[0]<lines.index(base.SHUTDOWN),
            'missing desktop, recovery or shutdown')

def replay(iso,d,inputs,source,fw,seeded,address_filter):
    record=boot_record(iso,d,fw,seeded)
    pes,staged=trace.validate_inputs(inputs,source['images'])
    rows=events(source['images'],seeded)
    log=(d/'serial.log').read_bytes()
    check_log(log,fw,rows)
    require(0<(d/'entry.log').stat().st_size<64*1024*1024,'invalid trace size')
    raw=(d/'entry.log').read_bytes()
    proof=trace.check_trace(raw,pes,seeded)
    negative=mutations(raw,log,rows,fw,pes,seeded)
    return dict(schema=1,iso_sha256=record['iso_sha256'],kernel_sha256=source['kernel_sha256'],
        firmware=fw,inputs=source,events=rows,trace=proof,address_filter=address_filter,
        serial_sha256=record['serial_sha256'],clean_terminal_shutdown=True,rejected=negative,
        staged=staged,boot_sha256=prepare.digest(d/'boot.json'),
        stage=('scheduled mozglue DLL activation only' if seeded else 'no entropy; no PE admission'),
        firefox_running=False,firefox_exe=False,mozglue=proof['mozglue_entered'],xul=False,browser_window=False)

def mutations(raw,log,rows,fw,pes,seeded):
    """Replay falsified byte translations, frames, phase and ownership claims."""
    rejected=[]
    def change(name,original,pattern,replacement,fn):
        require(pattern in original and pattern!=replacement,'inapplicable control: '+name)
        changed=original.replace(pattern,replacement,1)
        try:
            fn(changed)
        except ValueError:
            rejected.append(name)
        else:
            raise ValueError('accepted invalid evidence: '+name)
    def cpu(name,pattern,replacement):
        change(name,raw,pattern,replacement,lambda x:trace.check_trace(x,pes,seeded))
    def line(name,pattern,replacement):
        change(name,log,pattern,replacement,lambda x:check_log(x,fw,rows))
    line('browser assertion',b'browser=0',b'browser=1')
    line('missing cleanup',b'reclaimed=1',b'reclaimed=0')
    line('premature publication',b'published=0',b'published=1')
    line('missing desktop',b'desktop: started',b'no desktop')
    line('wrong mode',b'kwin-ff-moz',b'kwin-ff-duo')
    line('typed count',b'typed=35/35',b'typed=34/35')
    cpu('privilege level',b'CPL=3',b'CPL=0')
    cpu('missing calibration',b'RIP=0000000000401000',b'RIP=000000014003aeb0')
    if not seeded:
        line('unexpected admission',b'reason=cfg-cookie',b'reason=returned')
        cpu('unexpected signed translation',b'0x00401000:',b'0x181060710:')
        return rejected
    line('false return',b'result=1',b'result=0')
    line('unclaimed executable',b'exe=0',b'exe=1')
    line('wrong Mozilla callback',b'180052090,180053640',b'180052091,180053640')
    line('wrong Mozilla return',b'rip=6001018d result=1',b'rip=6001018d result=0')
    line('missing static TLS',b'index=1 tls=1',b'index=1 tls=0')
    line('wrong Mozilla transitions',b'calls=38 ',b'calls=37 ')
    line('unreviewed delay',b'delay=27 sealed=',b'delay=28 sealed=')
    line('wrong direct code count',b'code=68 data=4',b'code=67 data=5')
    line('missing import',b'private-iat=482',b'private-iat=481')
    line('wrong entry order',b'attach index=3',b'attach index=4')
    line('wrong release order',b'detach index=2',b'detach index=4')
    line('wrong service count',b'services=235 cfg=',b'services=234 cfg=')
    line('missing guard operation',b'cfg=34 ',b'cfg=33 ')
    line('missing callback',b'calls=357 ',b'calls=356 ')
    cpu('injected executable',b'0x18201ba60:',b'0x14003aeb0:')
    cpu('noncode Mozilla address',b'0x180053640:',b'0x180000000:')
    cpu('wrong original static TLS',b'0x180052090:  83 fa 02',b'0x180052090:  83 fa 03')
    cpu('wrong original DllMain',b'0x180053640:  48 89 5c',b'0x180053640:  48 89 5d')
    cpu('changed TLS filter',b'RIP=00000001800520f5',b'RIP=0000000180052095')
    cpu('missing thread TLS',b'RIP=00000001800520bd',b'RIP=00000001800520eb')
    cpu('absent DllMain state',b'RIP=000000018005365c',b'RIP=0000000180053661')
    cpu('driver slot',b'ff 15 30 0f 00 00',b'ff 15 38 0f 00 00')
    cpu('critical section op',b'b8 db 03 00 00',b'b8 da 03 00 00')
    cpu('FLS return',b'0x4e220000:  41 89 c2',b'0x4e220000:  41 89 c3')
    cpu('initializer return',b'0x4e0e0000:  41 89 c2',b'0x4e0e0000:  41 89 c3')
    cpu('destructor tail',b'0x1810609bc:  ff 25 be',b'0x1810609bc:  ff 25 bf')
    cpu('absent post-state',b'RIP=000000018106072c',b'RIP=0000000181060710')
    cpu('unwitnessed entry',b'RIP=0000000181060710',b'RIP=0000000181060715')
    cpu('shared FLS key',b'RCX=0000000000000002 RDX=0000000183008154',
                         b'RCX=0000000000000001 RDX=0000000183008154')
    for _,addr,name,rva in trace.trio.MODULES:
        prefix=f'0x{addr+rva:x}:  '.encode()
        cpu('wrong original '+name,prefix+b'48 89 5c',prefix+b'48 89 5d')
    for module in (trace.leaf.M1,trace.leaf.M2):
        pc=f'RIP={module[0]+module[6]:016x}'.encode()
        cpu('missing callback '+module[1],pc,b'RIP=000000018201ba60')
    def frame(pc,occurrence=0):
        pos=raw.index(trace.MARKER)
        for _ in range(occurrence+1):
            pos=raw.index(f'RIP={pc:016x} '.encode(),pos+1)
        start=raw.rindex(b'\nRAX=',0,pos)+1
        end=raw.index(b'\n',raw.index(b'\nEFER=',pos)+1)+1
        return raw[start:end]
    def register(name,pc,key,value):
        original=frame(pc)
        altered,n=re.subn(rb'\b('+key+rb'\s*=)[0-9a-f]{16}\b',lambda m:m[1]+f'{value:016x}'.encode(),original)
        require(n==1,'missing register for '+name)
        cpu(name,original,altered)
    pc=trace.trio.CPP+0x60710
    register('wrong C++ image argument',pc,b'RCX',trace.leaf.M2[0])
    register('wrong attach reason',pc,b'RDX',0)
    register('untrusted reserved argument',pc,b'R8',1)
    register('ABI stack alignment',pc,b'RSP',0x6fffffb0)
    register('foreign CR3',pc,b'CR3',0x7fff0000)
    register('disabled NX',pc,b'EFER',0x500)
    register('wrong returned boolean',trace.DRIVER+224,b'RAX',0)
    register('suppressed callback',trace.thunk(0x3fa),b'RDX',trace.trio.CPP+0x180)
    register('bad constructor range',trace.thunk(0x3f7),b'RCX',trace.trio.CPP+0x63678)
    register('reordered exit table',trace.thunk(0x3fb),b'RCX',trace.trio.CPP+0x952f8)
    register('wrong live heap allocation',trace.thunk(0x3b2)+7,b'RAX',0)
    register('untracked deallocation',trace.thunk(0x3b5),b'RCX',0x4401fff0)
    register('guard destination',trace.trio.DISPATCH,b'RAX',trace.trio.CPP+0x1000)
    register('bad dispatch handoff',trace.trio.CPP+0x91f0,b'R11',0)
    register('wrong TLS image',trace.TLS,b'RCX',trace.trio.CPP)
    register('wrong TLS reason',trace.TLS,b'RDX',2)
    register('non-null TLS reserved',trace.TLS,b'R8',1)
    register('wrong Mozilla attach',trace.MAIN,b'RDX',0)
    register('wrong Mozilla TEB data',trace.MOZ+0x520bd,b'RAX',0x4c000410)
    register('wrong Moz timing result',trace.thunk(0x2f2)+7,b'RAX',0)
    register('spurious notification disable',trace.thunk(0x2ef)+7,b'RAX',1)
    register('wrong DllMain boolean',trace.DRIVER+384,b'RAX',0)
    moz=frame(trace.MAIN)
    cpu('repeated Mozilla DllMain',moz,moz+moz)
    cpu('wrong Mozilla TEB',moz,moz.replace(b'GS =001b 0000000050000000',b'GS =001b 000000004a000000'))
    original=frame(pc)
    cpu('wrong TEB',original,original.replace(b'GS =001b 0000000050000000',b'GS =001b 000000004a000000'))
    cpu('repeated DllMain frame',original,original+original)
    modified=original.replace(b'RCX=0000000181000000',b'RCX=0000000182000000')
    modified=modified.replace(b'RFL=0000',b'RFL=0001')
    cpu('changed arguments masquerading as a resume',original,original+modified)
    return rejected
