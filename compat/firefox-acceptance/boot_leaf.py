#!/usr/bin/env python3
"""Verify one isolated signed DLL attachment, lifecycle and recovery. No browser."""
from pathlib import Path
import argparse,hashlib,json,os,re,sys
import boot_firefox as base
from boot_firefox import boot_guest,prepare,identity,serial,require,live_trace

HERE=Path(__file__).resolve().parent
FILTER=(base.BLOCKED_FILTER+',0x60007000..0x60009fff,0x60001000..0x600027ff,'
        '0x6000a000..0x6000dfff,0x4e220000..0x4e220fff,0x4e2f0000..0x4e2f0fff')
START=0x6000a000
DLL=0x182000000

def capture(opts):
    prepare.verify_signed(opts.release)
    source=identity.inside(opts.iso,opts.inputs,True)
    d=opts.out.resolve()
    if not opts.replay:
        require(not d.exists(),'fresh private output directory required')
        d.mkdir(mode=0o700,parents=True)
        wrapper=HERE/'trace-leaf.sh'
        require(FILTER in wrapper.read_text() and os.access(wrapper,os.X_OK),'wrong filter or missing executable bit')
        args=argparse.Namespace(iso=opts.iso,out=d,qemu=str(wrapper),
            ovmf_code=opts.ovmf_code if opts.uefi else None,
            ovmf_vars=opts.ovmf_vars if opts.uefi else None,ram=512,
            cpu=base.cpu_name(True,opts.rdrand),diagnostic=True,protect=True,
            no_input=False,timeout=120,checker=Path(serial.__file__))
        record=dict(passed=False,schema=1)
        try:
            boot_guest.perform(args,record)
        finally:
            (d/'boot.json').write_text(json.dumps(record,indent=2,sort_keys=True)+'\n')
    return source

def options():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('iso',type=Path)
    p.add_argument('out',type=Path)
    p.add_argument('--release',type=Path,required=True)
    p.add_argument('--inputs',type=Path,required=True)
    p.add_argument('--rdrand',action='store_true')
    p.add_argument('--uefi',action='store_true')
    p.add_argument('--ovmf-code',type=Path,default=os.getenv('OVMF_CODE','/usr/share/OVMF/OVMF_CODE_4M.fd'))
    p.add_argument('--ovmf-vars',type=Path,default=os.getenv('OVMF_VARS','/usr/share/OVMF/OVMF_VARS_4M.fd'))
    p.add_argument("--duo",action="store_true")
    p.add_argument('--replay',action='store_true')
    return p.parse_args()

# The two admitted images have similar code paths but distinct service
# payloads, slot numbers, entry sites and stack-return addresses.
M1=(DLL,'vcruntime140.dll',0x1ba60,0x1ba13,0x1ba49,0x262a8,0x5850,0x262e0)
M2=(0x183000000,'vcruntime140_1.dll',0x44a0,0x4453,0x4489,0x8128,0x35e0,0x8154)

def profiles(duo):
    return [M1,M2] if duo else [M1]

def signed_bytes(pe,rva,n):
    require(rva>=0 and any(start<=rva and rva+n<=start+min(raw,virtual)
        and flags&0xe0000000==0x60000000 for start,virtual,raw,disk,flags in pe.sections),
        'translated non-RX bytes')
    loc=pe.at(rva,n)
    return pe.data[loc:loc+n]

def support_bytes(duo):
    parts={0x4e220000:'4189c2b8c8020000cd80'}
    for i,mod in enumerate(profiles(duo)):
        start=(0x6000c000 if duo else START)+i*80
        parts[start]='ba01000000eb19'
        parts[start+16]='31d2eb0c'
        parts[start+32]='4883ec2848b9'+mod[0].to_bytes(8,'little').hex()+'4531c04531c9eb04'
        displacement=4096+8*i-(80*i+64)
        parts[start+58]='ff15'+displacement.to_bytes(4,'little').hex()+'89c34883c428b802000000cd80'
    for op in (0x3db,0x2c1,0x2c4,0x2c2,0x3df):
        parts[0x60001000+(op-0x100)*8]='b8'+op.to_bytes(4,'little').hex()+'cd80c3'
    return {start+i:b for start,value in parts.items() for i,b in enumerate(bytes.fromhex(value))}

def signed_segment(samples,mod,start,i,attach):
    addr,name,entry,ret1,ret0,lock,callback,fls=mod
    pcs=[item['RIP'] for item in samples]
    support=[start+(0 if attach else 16),start+32,start+58]
    support+=([0x600026d8,0x600026df,0x60001e08,0x60001e0f,0x60001e20,0x60001e27]
              if attach else [0x60001e10,0x4e220000,0x60001e17,0x600026f8,0x600026ff])
    support.append(start+64)
    signed=[pc for pc in pcs if pc>=DLL]
    require(signed and all(addr<=pc<addr+0x1000000 for pc in signed) and
            [pc for pc in pcs if pc<DLL]==support,'wrong lifecycle or owner sequence')
    require(pcs.count(addr+entry)==1 and pcs.count(addr+callback)==int(not attach),
            'missing or repeated signed DLL entry or FLS callback')
    def want(index,**regs):
        require(0<=index<len(samples) and all(samples[index][k]==v for k,v in regs.items()),
                'unexpected ABI register state at step '+str(index))
    want(0,RIP=support[0],RSP=0x6fffffd8)
    want(2,RIP=start+58,RCX=addr,RDX=int(attach),R8=0,R9=0,RSP=0x6fffffb0)
    want(3,RIP=addr+entry,RCX=addr,RDX=int(attach),R8=0,R9=0,RSP=0x6fffffa8)
    want(4,RIP=addr+entry+(28 if attach else 33),RSP=0x6fffff80)
    want(len(samples)-2,RIP=addr+(ret1 if attach else ret0))
    want(len(samples)-1,RIP=start+64,RAX=1,RSP=0x6fffffb0)
    if attach:
        want(pcs.index(0x600026d8),RCX=addr+lock,RDX=4000,R8=0)
        want(pcs.index(0x600026df),RAX=1)
        want(pcs.index(0x60001e08),RCX=addr+callback)
        want(pcs.index(0x60001e0f),RAX=i+1)
        want(pcs.index(0x60001e20),RCX=i+1,RDX=addr+fls)
        want(pcs.index(0x60001e27),RAX=1)
    else:
        want(pcs.index(0x60001e10),RCX=i+1)
        pos=pcs.index(addr+callback)
        want(pos,RCX=addr+fls,RSP=0x6ffffee8)
        require(pos==pcs.index(0x60001e10)+1 and pos<pcs.index(0x4e220000),
                'bad callback dispatch')
        want(pcs.index(0x4e220000),RSP=0x6ffffef0)
        want(pcs.index(0x60001e17),RAX=1)
        want(pcs.index(0x600026f8),RCX=addr+lock)
    return dict(module=name,entry=hex(addr+entry),action='attach' if attach else 'detach',
        result=True,fls_callback=hex(addr+callback) if not attach else None,
        signed_rvas=[hex(a-addr) for a in signed],
        normal_api_calls=['InitializeCriticalSectionEx','FlsAlloc','FlsSetValue']
                         if attach else ['FlsFree','DeleteCriticalSection'])

def check_trace(raw,pes,seeded,duo):
    require(0<len(raw)<1048576,'invalid trace length')
    if not seeded:
        return dict(control=base.observed_trace(raw,True,False),signed_calls=0,
                    sha256=hashlib.sha256(raw).hexdigest())
    # No assumption that the launcher text proves entry. Verify the true
    # process registers and translation bytes independently of the serial log.
    first=0x6000c000 if duo else START
    marker=f'----------------\nIN: \n0x{first:x}:'.encode()
    require(marker in raw,'missing user driver')
    idx=raw.index(marker)
    control=base.observed_trace(raw[:idx],True,True)
    text=raw[idx:].decode('ascii')
    allow=support_bytes(duo)
    observed=set()
    samples=[]
    # QEMU logs at most eight instruction bytes per line; long instructions
    # continue on a line with an address but no disassembly. Verify both.
    for block in re.split(r'(?m)(?=^RAX=)',text):
        if block.startswith('RAX='):
            item=live_trace._record(block)
            require(item['RIP'] in observed,'missing or late translated instruction')
            if not samples or item!=samples[-1]:
                samples.append(item)
        for line in block.splitlines():
            if not line.startswith('0x'):continue
            match=re.match(r'^0x([0-9a-fA-F]+):\s+((?:[0-9a-f]{2}(?: |$))+)',line)
            require(match,'malformed address/byte line')
            at=int(match[1],16)
            data=bytes.fromhex(match[2])
            require(1<=len(data)<=8,'invalid translated byte count')
            if at>=DLL:
                base_va=at & ~0xffffff
                require(base_va in pes and signed_bytes(pes[base_va],at-base_va,len(data))==data,
                        'different original PE bytes')
            else:
                require(all(allow.get(at+i)==b for i,b in enumerate(data)),
                        'wrong user driver, support bytes or unexpected executable image')
            observed.update(range(at,at+len(data)))
    require(len(re.findall(r'^RAX=',text,re.M))==text.count('RIP=') and
            len({s['CR3'] for s in samples})==1,'wrong process context')
    require(set(allow)<=observed,'incomplete driver or typed thunk translations')
    mods=profiles(duo)
    for addr,name,entry,*_ in mods:
        require(set(range(addr+entry,addr+entry+28))<=observed,'incomplete signed entry block')
    left=0
    calls=[]
    for attach in (True,False):
        for i in (range(len(mods)) if attach else reversed(range(len(mods)))):
            start=first+80*i
            right=next((k+1 for k in range(left,len(samples)) if samples[k]['RIP']==start+64),0)
            require(right>left,'driver did not regain control')
            calls.append(signed_segment(samples[left:right],mods[i],start,i,attach))
            left=right
    require(left==len(samples),'execution after final signed release')
    signed=[s['RIP'] for s in samples if s['RIP']>=DLL]
    return dict(control=control,cpl=3,nx_enabled=True,one_sealed_process=True,
        signed_calls=len(calls),lifecycle=calls,
        distinct_signed_blocks=len(set(signed)),signed_block_samples=len(signed),
        verified_rx_bytes=sum(a>=DLL for a in observed),sha256=hashlib.sha256(raw).hexdigest(),
        other_staged_pe_observed=False)

def pair_line(images,pe):
    """Independently verify all secondary DIR64 slots and the sealed image digest."""
    import struct
    facts=images['vcruntime140.dll']['runtime']
    second=images['vcruntime140_1.dll']['normal_links']
    require((facts['dir64'],facts['eh'],second['providers'],second['code'],second['missing'])==
            (196,15,22,5,0),'second runtime typed dependency mismatch')
    require(pe.identity['sha256']==prepare.LAUNCHER_CLOSURE[M2[1]][1],'unrecognized runtime')
    original=pe.identity['image_base']
    header,=pe.n('I',pe.opt+60)
    staged=bytearray(pe.identity['image_bytes'])
    staged[:header]=pe.data[:header]
    for rva,_,n,disk,_ in pe.sections:
        staged[rva:rva+n]=pe.data[disk:disk+n]
    reloc,size=pe.descriptor(5)
    end=reloc+size
    locations=set()
    pages={}
    while reloc<end:
        page,n=pe.n('II',pe.at(reloc,8))
        require(page not in pages and n>=8 and n%4==0 and reloc+n<=end,'bad relocation page')
        pages[page]=0
        for i in range(8,n,2):
            slot,=pe.n('H',pe.at(reloc+i,2))
            if slot==0:
                require(i==n-2,'interior relocation padding')
                continue
            rva=page+(slot&4095)
            require(slot>>12==10 and rva not in locations and not rva%8,'invalid DIR64')
            locations.add(rva)
            ptr,=pe.n('Q',pe.at(rva,8))
            require(original<=ptr<original+len(staged),'external relocation pointer')
            struct.pack_into('<Q',staged,rva,M2[0]+ptr-original)
            pages[page]+=1
        reloc+=n
    require(pages=={0x5000:126,0x6000:13,0x8000:3} and
            hashlib.sha256(staged).hexdigest()=='ec8fa0c1caaf0f8dc84ccc906c6a8dcc3401a86376765e0b0529563171de9fb3',
            'changed secondary relocation layout')
    table,count=pe.n('QQ',pe.at(pe.descriptor(10)[0]+264,16))
    require(count==6,'wrong secondary continuation count')
    flags,=pe.n('I',pe.at(pe.descriptor(10)[0]+144,4))
    require(flags==0x10417500 and 4+(flags>>28)==5,'unexpected table stride')
    records=[pe.n('IB',pe.at(table-original+j*5,5)) for j in range(count)]
    require(not any(tag for _,tag in records),'unverified continuation tag')
    addresses=[a for a,_ in records]
    require(sorted(set(addresses))==list(addresses),'continuation order')
    for rva in addresses:
        signed_bytes(pe,rva,1)
    return 'KWIN-FF: pair order=3,4 dir64=338 eh=21 services=57 direct=5 private-iat=62 active=0'

def expected(images,pes,seeded,duo):
    require(images[M1[1]]['normal_links']['providers']==35,'typed leaf is incomplete')
    events=[e for e in base.expected_lines(images,seeded) if
        not e.startswith(('KWIN-FF: startup ','KWIN-FF: guard ','KWIN-FF: STOP '))]
    tag='KWIN-DUO' if duo else 'KWIN-LEAF'
    if duo:
        index=next(i for i,e in enumerate(events) if e.startswith('KWIN-FF: policy '))
        events.insert(index,pair_line(images,pes[M2[0]]))
    events.append(f'{tag}: guard targets=1311 entropy={int(seeded)} seeded={int(seeded)}')
    if seeded:
        events.append('KWIN-DUO: admitted=3,4 entries=18201ba60,1830044a0 services=57 direct=5 sealed=1 other-pe=0'
            if duo else 'KWIN-LEAF: admitted=vcruntime140.dll base=182000000 entry=18201ba60 imports=35 sealed=1 other-pe=0')
        mods=profiles(duo)
        for attach in (True,False):
            for i in (range(len(mods)) if attach else reversed(range(len(mods)))):
                action='attach' if attach else 'detach'
                who=f' index={3+i}' if duo else ''
                ret=(0x6000c000 if duo else START)+80*i+77
                events.append(f'{tag}: {action}{who} status=0 cs=23 vector=80 rip={ret:x} result=1 '
                              f'calls=4 services={3 if attach else 2} cfg=0 refused=0 ok=1')
        events.append('KWIN-DUO: phase=complete attached=0 complete=1 browser=0'
            if duo else 'KWIN-LEAF: phase=complete state=6 typed=35 browser=0')
    reason='returned' if seeded else 'cfg-cookie'
    mode='runtime-pair' if duo else 'runtime-only'
    flag=f'complete={int(seeded)}' if duo else f'state={6 if seeded else 1}'
    return events+[f'{tag}: STOP stage={mode} reason={reason} {flag} browser=0 published=0 reclaimed=1']

def check_log(raw,fw,events,duo):
    require(serial.inspect(raw,require_desktop=True,protect=True)['ok'],'failed guest controls')
    lines=[serial.TIMESTAMP.sub('',serial.OVMF.sub('',line.rstrip('\r')))
          for line in raw.decode('utf-8','replace').split('\n')]
    expected_fw='UEFI' if fw=='uefi' else 'legacy BIOS'
    require(any(s.startswith('KamenOS ') and ' starting, firmware: '+expected_fw in s for s in lines),
            'wrong firmware')
    cmd=base.COMMAND.replace('kwin-firefox','kwin-ff-duo' if duo else 'kwin-ff-leaf')
    observed=[s for s in lines if s.startswith('cmdline:') or 'KWIN' in s]
    require(observed==[cmd,*serial.SUITE,*serial.PROTECTIONS,*events],'unexpected runtime transcript')
    mounts=[i for i,s in enumerate(lines) if s.startswith('falsfs: mounted') and 'from ram0' in s]
    desktops=[i for i,s in enumerate(lines) if serial.DESKTOP.fullmatch(s)]
    require(len(mounts)==len(desktops)==lines.count(base.SHUTDOWN)==1 and
            lines.index(events[-1])<mounts[0]<desktops[0]<lines.index(base.SHUTDOWN),
            'missing desktop, recovery or shutdown')

def mutations(raw,serial_raw,events,fw,pes,seeded,duo):
    rejected=[]
    def change(name,original,pattern,replacement,fn):
        require(pattern in original,'inapplicable control '+name)
        changed=original.replace(pattern,replacement,1)
        try:
            fn(changed)
        except ValueError:
            rejected.append(name)
        else:
            raise ValueError('accepted invalid evidence: '+name)
    def cpu(*args):
        change(args[0],raw,*args[1:],lambda x:check_trace(x,pes,seeded,duo))
    def line(*args):
        change(args[0],serial_raw,*args[1:],lambda x:check_log(x,fw,events,duo))
    line('browser assertion',b'browser=0',b'browser=1')
    line('missing cleanup',b'reclaimed=1',b'reclaimed=0')
    line('missing desktop',b'desktop: started',b'no desktop')
    line('wrong mode',b'kwin-ff-',b'kwin-unknown-')
    line('typed count',b'typed=35/35',b'typed=34/35')
    cpu('privilege level',b'CPL=3',b'CPL=0')
    cpu('missing calibration',b'RIP=0000000000401000',b'RIP=000000014003aeb0')
    if seeded:
        line('false return',b'result=1',b'result=0')
        line('unclaimed module',b'other-pe=0',b'other-pe=1')
        line('wrong service set',b'services=3 cfg=',b'services=4 cfg=')
        cpu('injected executable',b'0x18201ba60:',b'0x14003aeb0:')
        cpu('driver slot',b'ff 15 c0 0f 00 00',b'ff 15 c8 0f 00 00')
        cpu('critical section op',b'b8 db 03 00 00',b'b8 da 03 00 00')
        cpu('FLS return',b'0x4e220000:  41 89 c2',b'0x4e220000:  41 89 c3')
        cpu('absent post-state',b'RIP=000000018201ba7c',b'RIP=000000018201ba60')
        cpu('unwitnessed entry',b'RIP=000000018201ba60',b'RIP=000000018201ba65')
        cpu('ABI argument',b'RCX=0000000182000000 RDX=0000000000000001',
                           b'RCX=0000000182000000 RDX=0000000000000002')
        cpu('CPU stack',b'RSP=000000006fffffa8',b'RSP=000000006fffffb8')
        for module in profiles(duo):
            entry=module[0]+module[2]
            prefix=f'0x{entry:x}:  '.encode()
            cpu('wrong original '+module[1],prefix+b'48 89 5c',prefix+b'48 89 5d')
            callback=f'RIP={module[0]+module[6]:016x}'.encode()
            cpu('missing callback '+module[1],callback,b'RIP=000000018201ba60')
        if duo:
            line('wrong attach order',b'attach index=3',b'attach index=4')
            line('incomplete secondary binding',b'private-iat=62',b'private-iat=61')
            cpu('shared FLS key',b'RCX=0000000000000002 RDX=0000000183008154',
                                 b'RCX=0000000000000001 RDX=0000000183008154')
    else:
        line('unexpected admission',b'reason=cfg-cookie',b'reason=returned')
        cpu('forged translation',b'0x00401000:',b'0x18201ba60:')
    return rejected

def replay(iso,d,inputs,source,fw,seeded,duo):
    record=json.loads((d/'boot.json').read_text())
    require(record['iso_sha256']==prepare.digest(iso) and record['firmware']==fw and
        record['cpu']==base.cpu_name(True,seeded) and record['ram_mib']==512 and
        record['mode']=='diagnostic' and record['protections'] is True and
        record['passed'] is True and record['qemu_exit']==0 and record['guest_disks']==0 and
        record['network'] is False and record['keyboard_verified'] is True and
        record['checked_protocol'] is True,'wrong boot identity, isolation or protocol')
    if fw=='uefi':
        require(record['ovmf_code_sha256']!=record['ovmf_vars_sha256'],'wrong UEFI firmware')
    else:
        require('ovmf_code_sha256' not in record and 'ovmf_vars_sha256' not in record,
                'unexpected UEFI firmware')
    for name,file in (('serial','serial.log'),('desktop','desktop.png'),('terminal','terminal.png')):
        require(prepare.digest(d/file)==record[name+'_sha256'],'changed '+file)
    require(record['desktop_sha256']!=record['terminal_sha256'],'no distinct interactive terminal')
    pes={a:identity.launch_graph.ReadOnlyPE(inputs/name) for a,name,*_ in profiles(duo)}
    events=expected(source['images'],pes,seeded,duo)
    log=(d/'serial.log').read_bytes()
    check_log(log,fw,events,duo)
    raw=(d/'entry.log').read_bytes()
    proof=check_trace(raw,pes,seeded,duo)
    negative=mutations(raw,log,events,fw,pes,seeded,duo)
    return dict(schema=1,iso_sha256=record['iso_sha256'],kernel_sha256=source['kernel_sha256'],
        firmware=fw,inputs=source,events=events,trace=proof,address_filter=FILTER,
        serial_sha256=record['serial_sha256'],clean_terminal_shutdown=True,rejected=negative,
        stage=('signed runtime activation only' if seeded else 'no entropy; no PE admission'),
        firefox_running=False,firefox_exe=False,mozglue=False,xul=False,browser_window=False)

def main():
    opts=options()
    source=capture(opts)
    manifest=opts.out/'runtime.json'
    proof=replay(opts.iso,opts.out,opts.inputs,source,'uefi' if opts.uefi else 'bios',opts.rdrand,opts.duo)
    if opts.replay:
        require(proof==json.loads(manifest.read_text()),'replay report differs')
    else:
        manifest.write_text(json.dumps(proof,indent=2,sort_keys=True)+'\n')
    print(f"{proof['firmware']}: {proof['stage']}; {proof['trace']['signed_calls']} DllMain calls; "
          f"{len(proof['rejected'])} negative controls rejected. Firefox.exe did not run.")

if __name__=='__main__':
    main()
