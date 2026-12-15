"""Cross-check boot metadata, exact lifecycle order, guest recovery and controls."""
import json
import re
import boot_firefox as base
from boot_firefox import prepare,serial,require
import trio_trace as trace

def events(images,seeded):
    rows=[row for row in base.expected_lines(images,seeded)
          if not row.startswith(('KWIN-FF: startup ','KWIN-FF: guard ','KWIN-FF: STOP '))]
    rows.append(f'KWIN-TRIO: guard targets=1311 entropy={int(seeded)} seeded={int(seeded)}')
    if seeded:
        rows.append('KWIN-TRIO: admitted=3,4,2 entries=18201ba60,1830044a0,181060710 '
                    'services=224 direct=23 private-iat=247 sealed=1 other-pe=0')
        for action in ('attach','detach'):
            attach=action=='attach'
            for i in ((0,1,2) if attach else (2,1,0)):
                number=trace.MODULES[i][0]
                ret=trace.DRIVER+80*i+77
                calls,count,cfg=trace.CPP_COUNTS[attach] if i==2 else (4,3 if attach else 2,0)
                rows.append(f'KWIN-TRIO: {action} index={number} status=0 cs=23 vector=80 rip={ret:x} '
                            f'result=1 calls={calls} services={count} cfg={cfg} refused=0 ok=1')
        rows.append('KWIN-TRIO: phase=complete attached=0 complete=1 browser=0')
    reason='returned' if seeded else 'cfg-cookie'
    rows.append(f'KWIN-TRIO: STOP stage=runtime-trio reason={reason} complete={int(seeded)} '
                'browser=0 published=0 reclaimed=1')
    return rows

def check_log(raw,fw,rows):
    require(serial.inspect(raw,require_desktop=True,protect=True)['ok'],'failed guest controls')
    lines=[serial.TIMESTAMP.sub('',serial.OVMF.sub('',line.rstrip('\r')))
          for line in raw.decode('utf-8','replace').split('\n')]
    expected_fw='UEFI' if fw=='uefi' else 'legacy BIOS'
    require(any(s.startswith('KamenOS ') and ' starting, firmware: '+expected_fw in s for s in lines),
            'wrong firmware')
    cmd=base.COMMAND.replace('kwin-firefox','kwin-ff-trio')
    observed=[s for s in lines if s.startswith('cmdline:') or 'KWIN' in s]
    require(observed==[cmd,*serial.SUITE,*serial.PROTECTIONS,*rows],'unexpected trio transcript')
    mounts=[i for i,s in enumerate(lines) if s.startswith('falsfs: mounted') and 'from ram0' in s]
    desktops=[i for i,s in enumerate(lines) if serial.DESKTOP.fullmatch(s)]
    require(len(mounts)==len(desktops)==lines.count(base.SHUTDOWN)==1 and
            lines.index(rows[-1])<mounts[0]<desktops[0]<lines.index(base.SHUTDOWN),
            'missing desktop, recovery or shutdown')

def boot_record(iso,d,fw,seeded):
    record=json.loads((d/'boot.json').read_text())
    require(record['iso_sha256']==prepare.digest(iso) and record['firmware']==fw and
        record['cpu']==base.cpu_name(True,seeded) and record['ram_mib']==512 and
        record['mode']=='diagnostic' and record['protections'] is True and
        record['passed'] is True and record['qemu_exit']==0 and record['guest_disks']==0 and
        record['network'] is False and record['keyboard_verified'] is True and
        record['checked_protocol'] is True,'wrong boot identity, isolation or protocol')
    if fw=='uefi':
        hashes=[record[key+'_sha256'] for key in ('ovmf_code','ovmf_vars')]
        require(hashes[0]!=hashes[1] and all(re.fullmatch('[a-f0-9]{64}',s) for s in hashes),
                'wrong UEFI firmware')
    else:
        require('ovmf_code_sha256' not in record and 'ovmf_vars_sha256' not in record,
                'unexpected UEFI firmware')
    for key,file in (('serial','serial.log'),('desktop','desktop.png'),('terminal','terminal.png')):
        require(prepare.digest(d/file)==record[key+'_sha256'],'changed '+file)
    require(record['desktop_sha256']!=record['terminal_sha256'],'no distinct interactive terminal')
    return record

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
        stage=('signed runtime trio activation only' if seeded else 'no entropy; no PE admission'),
        firefox_running=False,firefox_exe=False,mozglue=False,xul=False,browser_window=False)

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
    line('wrong mode',b'kwin-ff-trio',b'kwin-ff-duo')
    line('typed count',b'typed=35/35',b'typed=34/35')
    cpu('privilege level',b'CPL=3',b'CPL=0')
    cpu('missing calibration',b'RIP=0000000000401000',b'RIP=000000014003aeb0')
    if not seeded:
        line('unexpected admission',b'reason=cfg-cookie',b'reason=returned')
        cpu('unexpected signed translation',b'0x00401000:',b'0x181060710:')
        return rejected
    line('false return',b'result=1',b'result=0')
    line('unclaimed module',b'other-pe=0',b'other-pe=1')
    line('missing import',b'private-iat=247',b'private-iat=246')
    line('wrong entry order',b'attach index=3',b'attach index=4')
    line('wrong release order',b'detach index=2',b'detach index=4')
    line('wrong service count',b'services=235 cfg=',b'services=234 cfg=')
    line('missing guard operation',b'cfg=34 ',b'cfg=33 ')
    line('missing callback',b'calls=357 ',b'calls=356 ')
    cpu('injected executable',b'0x18201ba60:',b'0x14003aeb0:')
    cpu('unexpected mozglue',b'0x1830044a0:',b'0x180000000:')
    cpu('driver slot',b'ff 15 30 0f 00 00',b'ff 15 38 0f 00 00')
    cpu('critical section op',b'b8 db 03 00 00',b'b8 da 03 00 00')
    cpu('FLS return',b'0x4e220000:  41 89 c2',b'0x4e220000:  41 89 c3')
    cpu('initializer return',b'0x4e0e0000:  41 89 c2',b'0x4e0e0000:  41 89 c3')
    cpu('destructor tail',b'0x1810609bc:  ff 25 be',b'0x1810609bc:  ff 25 bf')
    cpu('absent post-state',b'RIP=000000018106072c',b'RIP=0000000181060710')
    cpu('unwitnessed entry',b'RIP=0000000181060710',b'RIP=0000000181060715')
    cpu('shared FLS key',b'RCX=0000000000000002 RDX=0000000183008154',
                         b'RCX=0000000000000001 RDX=0000000183008154')
    for _,addr,name,rva in trace.MODULES:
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
    pc=trace.CPP+0x60710
    register('wrong C++ image argument',pc,b'RCX',trace.leaf.M2[0])
    register('wrong attach reason',pc,b'RDX',0)
    register('untrusted reserved argument',pc,b'R8',1)
    register('ABI stack alignment',pc,b'RSP',0x6fffffb0)
    register('foreign CR3',pc,b'CR3',0x7fff0000)
    register('disabled NX',pc,b'EFER',0x500)
    register('wrong returned boolean',trace.DRIVER+224,b'RAX',0)
    register('suppressed callback',trace.thunk(0x3fa),b'RDX',trace.CPP+0x180)
    register('bad constructor range',trace.thunk(0x3f7),b'RCX',trace.CPP+0x63678)
    register('reordered exit table',trace.thunk(0x3fb),b'RCX',trace.CPP+0x952f8)
    register('wrong live heap allocation',trace.thunk(0x3b2)+7,b'RAX',0)
    register('untracked deallocation',trace.thunk(0x3b5),b'RCX',0x4401fff0)
    register('guard destination',trace.DISPATCH,b'RAX',trace.CPP+0x1000)
    register('bad dispatch handoff',trace.CPP+0x91f0,b'R11',0)
    original=frame(pc)
    cpu('wrong TEB',original,original.replace(b'GS =001b 0000000050000000',b'GS =001b 000000004a000000'))
    cpu('repeated DllMain frame',original,original+original)
    modified=original.replace(b'RCX=0000000181000000',b'RCX=0000000182000000')
    modified=modified.replace(b'RFL=0000',b'RFL=0001')
    cpu('changed arguments masquerading as a resume',original,original+modified)
    return rejected
