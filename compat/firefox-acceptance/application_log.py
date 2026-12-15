"""Cross-check immutable evidence against this exact private startup stop."""
import re
import boot_firefox as base
from boot_firefox import prepare,serial,require
import quad_log
import exe_image
import exe_trace as trace
import application_trace as app
from trio_log import boot_record

def events(images,seeded):
    # The current EXE probe and the isolated four-DLL probe share early
    # guard setup, then execute different private transactions. The general
    # ledger still needs three operations; private denials are not support.
    prior=quad_log.events(images,seeded)
    end=next(i for i,s in enumerate(prior) if s.startswith('KWIN-MOZ: guard'))
    rows=prior[:end+1]
    require(images['firefox.exe']['normal_links']==dict(code=86,data=2,providers=233,missing=3,
            first='kernel32.dll!CreateProcessW'),'unsupported general EXE account')
    if seeded:
        rows.append('KWIN-EXE: admitted=3,4,2,1 entries=18201ba60,1830044a0,181060710,180052090,180053640 '
                    'private-iat=806 direct=160 provider=643 restricted=3 delay=105 sealed=1 exe=0')
        rows.extend(s.replace('KWIN-MOZ:','KWIN-EXE:') for s in prior if s.startswith('KWIN-MOZ: attach '))
        for i in (1,2):
            rows.append(f'KWIN-EXE: application slot={i} attach=1 target={trace.DESTS[i]:x} status=0 cs=23 '
                        f'vector=80 rip={trace.STARTS[i]+77:x} result=0 calls=1 services=0 cfg=0 '
                        'refused=0 terminal=0 returned=1')
        rows.append('KWIN-EXE: application slot=0 attach=1 target=14003aeb0 status=2 cs=23 vector=80 '
                    'rip=6000262f result=0 calls=237 services=231 cfg=2 refused=3c5 terminal=0 returned=0')
        rows.append('KWIN-EXE: phase=main-entry attached=4 complete=0 browser=0')
    reason='blocked' if seeded else 'cfg-cookie'
    rows.append(f'KWIN-EXE: STOP stage=runtime-exe reason={reason} complete=0 browser=0 published=0 reclaimed=1')
    return rows

def check_log(raw,fw,rows):
    require(serial.inspect(raw,require_desktop=True,protect=True)['ok'],'failed guest controls')
    lines=[serial.TIMESTAMP.sub('',serial.OVMF.sub('',line.rstrip('\r')))
          for line in raw.decode('utf-8','replace').split('\n')]
    expected_fw='UEFI' if fw=='uefi' else 'legacy BIOS'
    require(any(s.startswith('KamenOS ') and ' starting, firmware: '+expected_fw in s for s in lines),
            'wrong firmware')
    cmd=base.COMMAND.replace('kwin-firefox','kwin-ff-exe')
    observed=[s for s in lines if s.startswith('cmdline:') or 'KWIN' in s]
    require(observed==[cmd,*serial.SUITE,*serial.PROTECTIONS,*rows],'unexpected EXE transcript')
    mounts=[i for i,s in enumerate(lines) if s.startswith('falsfs: mounted') and 'from ram0' in s]
    desktops=[i for i,s in enumerate(lines) if serial.DESKTOP.fullmatch(s)]
    require(len(mounts)==len(desktops)==lines.count(base.SHUTDOWN)==1 and
            lines.index(rows[-1])<mounts[0]<desktops[0]<lines.index(base.SHUTDOWN),
            'missing desktop, recovery or shutdown')

def replay(iso,d,inputs,source,fw,seeded,address_filter):
    record=boot_record(iso,d,fw,seeded)
    pes,staged=exe_image.validate_inputs(inputs,source['images'])
    rows=events(source['images'],seeded)
    log=(d/'serial.log').read_bytes()
    check_log(log,fw,rows)
    require(0<(d/'entry.log').stat().st_size<64*1024*1024,'invalid trace size')
    raw=(d/'entry.log').read_bytes()
    proof=app.check_trace(raw,pes,seeded)
    negative=mutations(raw,log,rows,fw,pes,seeded)
    return dict(schema=1,iso_sha256=record['iso_sha256'],kernel_sha256=source['kernel_sha256'],
        firmware=fw,inputs=source,events=rows,trace=proof,address_filter=address_filter,
        serial_sha256=record['serial_sha256'],clean_terminal_shutdown=True,rejected=negative,
        staged=staged,boot_sha256=prepare.digest(d/'boot.json'),
        stage=('signed application main isolated stop at IsWow64Process'
               if seeded else 'no entropy; no PE admission'),
        firefox_running=False,firefox_exe=proof['firefox_exe'],mozglue=proof['firefox_exe'],
        application_main=proof.get('application_main',False),xul=False,browser_window=False)

def mutations(raw,log,rows,fw,pes,seeded):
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
        change(name,raw,pattern,replacement,lambda x:app.check_trace(x,pes,seeded))
    def line(name,pattern,replacement):
        change(name,log,pattern,replacement,lambda x:check_log(x,fw,rows))
    line('browser assertion',b'browser=0',b'browser=1')
    line('missing cleanup',b'reclaimed=1',b'reclaimed=0')
    line('premature publication',b'published=0',b'published=1')
    line('missing desktop',b'desktop: started',b'no desktop')
    line('wrong mode',b'kwin-ff-exe',b'kwin-ff-moz')
    line('misrepresented provider count',b'providers=233 missing=3',b'providers=236 missing=0')
    cpu('privilege level',b'CPL=3',b'CPL=0')
    cpu('missing calibration',b'RIP=0000000000401000',b'RIP=000000014003aeb0')
    if not seeded:
        line('unexpected admission',b'reason=cfg-cookie',b'reason=returned')
        cpu('unexpected signed translation',b'0x00401000:',b'0x14003aeb0:')
        return rejected
    line('unclaimed side effect',b'restricted=3',b'restricted=0')
    line('missing import',b'private-iat=806',b'private-iat=805')
    line('delay not immediate',b'delay=105',b'delay=104')
    line('wrong dependency order',b'attach index=3',b'attach index=4')
    line('failed DllMain',b'result=1',b'result=0')
    line('missing static TLS',b'slot=1 attach=1',b'slot=2 attach=1')
    line('wrong TLS target',b'target=140038120',b'target=140034a80')
    line('missing TLS return',b'terminal=0 returned=1',b'terminal=0 returned=0')
    line('wrong EXE target',b'target=14003aeb0',b'target=14003aeb1')
    line('false EXE return',b'terminal=0 returned=0',b'terminal=0 returned=1')
    line('wrong stop',b'refused=3c5',b'refused=0')
    line('wrong count',b'calls=237 services=',b'calls=236 services=')
    line('false success',b'complete=0',b'complete=1')
    cpu('wrong original dependency',b'0x180053640:  48 89 5c',b'0x180053640:  48 89 5d')
    cpu('wrong TLS driver slot 1',b'ff 15 c8 0e 00 00',b'ff 15 c0 0e 00 00')
    cpu('wrong TLS driver slot 2',b'ff 15 80 0e 00 00',b'ff 15 88 0e 00 00')
    cpu('wrong EXE driver slot',b'0x6001203a:  ff 15 c0',b'0x6001203a:  ff 15 c8')
    cpu('changed TLS1 byte',b'0x140034a80:  56',b'0x140034a80:  57')
    cpu('changed TLS2 byte',b'0x140038120:  83 fa 02',b'0x140038120:  83 fa 03')
    cpu('changed EXE byte',b'0x14003aeb0:  48 83 ec 28',b'0x14003aeb0:  48 83 ec 20')
    cpu('incorrect entry successor',b'RIP=000000014003aed0',b'RIP=000000014003aeb0')
    cpu('missing entry return',b'RIP=000000014003aeb9',b'RIP=000000014003aeb0')
    cpu('false application main',b'RIP=000000014003ad30',b'RIP=0000000140020e40')
    cpu('wrong CRT dependency',b'RIP=0000000140038320',b'RIP=000000014003ad30')
    cpu('different filter API',b'0x60002098:  b8 13',b'0x60002098:  b8 12')
    def remove_witness(name,pc):
        # Remove every matching CPU state, not just the first record: an
        # exact RF resume can still be an independently valid witness.
        ranges=[]
        for m in re.finditer(f'RIP={pc:016x} '.encode(),raw):
            start=raw.rindex(b'\nRAX=',0,m.start())+1
            end=raw.index(b'\n',raw.index(b'\nEFER=',m.end())+1)+1
            ranges.append((start,end))
        require(ranges,'entry must have a witness')
        changed=raw
        for start,end in reversed(ranges):
            changed=changed[:start]+changed[end:]
        cpu(name,raw,changed)
    def frame(pc):
        pos=raw.index(f'RIP={pc:016x} '.encode(),raw.index(trace.quad.MARKER))
        start=raw.rindex(b'\nRAX=',0,pos)+1
        end=raw.index(b'\n',raw.index(b'\nEFER=',pos)+1)+1
        return raw[start:end]
    def register(name,pc,key,value):
        original=frame(pc)
        altered,n=re.subn(rb'\b('+key+rb'\s*=)[0-9a-f]{16}\b',lambda m:m[1]+f'{value:016x}'.encode(),original)
        require(n==1,'missing register for '+name)
        cpu(name,original,altered)
    pc=trace.ENTRY
    register('wrong EXE stack',pc,b'RSP',trace.BEFORE)
    register('wrong EXE arguments',pc,b'RCX',trace.BASE)
    register('wrong startup frame',pc,b'R8',1)
    register('foreign CR3',pc,b'CR3',0x7fff0000)
    register('disabled NX',pc,b'EFER',0x500)
    register('wrong cookie',trace.BASE+0x3aeec,b'RAX',0x2b992ddfa232)
    register('incorrect complement',pc+9,b'RAX',0)
    register('wrong CRT call',trace.BASE+0x38320,b'RCX',0)
    register('wrong first TLS image',trace.TLS[0],b'RCX',trace.quad.MOZ)
    register('wrong second TLS reason',trace.TLS[1],b'RDX',2)
    register('missing stack probe',trace.BASE+0x3ac30,b'R11',0)
    register('wrong TLS vector index',trace.quad.MOZ+0x520bd,b'RAX',0x4c000400)
    register('wrong EXE initializer',trace.BASE+0x3ac40,b'RSP',0x6fffff60)
    register('wrong filter pointer',trace.thunk(0x313),b'RCX',0)
    original=frame(pc)
    remove_witness('missing CPU witness',pc)
    cpu('repeated EXE entry',original,original+original)
    cpu('wrong TEB',original,original.replace(b'GS =001b 0000000050000000',b'GS =001b 000000004a000000'))
    duplicate=original.replace(b'RDX=0000000000000000',b'RDX=0000000000000001')
    cpu('RF with changed arguments',original,original+duplicate.replace(b'RFL=0000',b'RFL=0001'))

    cpu('incorrect original signed call',b'0x14003ae3a:  e8 01',b'0x14003ae3a:  e8 02')
    cpu('counterfeit main bytes',b'0x140020e40:  41 57',b'0x140020e40:  41 56')
    cpu('wrong application post-state',b'RIP=0000000140020e8b',b'RIP=0000000140020e40')
    cpu('wrong second initializer',b'RIP=0000000140017800',b'RIP=000000014003ad10')
    register('wrong argc',trace.LAUNCHER,b'RCX',3)
    register('wrong argv',trace.LAUNCHER,b'RDX',0)
    register('wrong envp',trace.LAUNCHER,b'R8',0)
    register('unseeded app cookie',trace.thunk(0x208),b'RAX',0)
    register('unrelated registry module',trace.thunk(0x1fa),b'RCX',0)
    register('incorrect folder result',trace.thunk(0x1ee)+7,b'RAX',0)
    register('wrong process handle',trace.thunk(0x3c5),b'RCX',0)
    register('wrong process query pointer',trace.thunk(0x3c5),b'RDX',0)
    main=frame(trace.LAUNCHER)
    remove_witness('missing main state',trace.LAUNCHER)
    cpu('repeated main',main,main+main)
    cpu('false DLL PE entry in app',main,main.replace(b'140020e40',b'180053640'))
    return rejected
