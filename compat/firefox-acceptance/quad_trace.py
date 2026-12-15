"""Authenticated four-DLL QEMU evidence. No Firefox executable permission."""
import hashlib
import struct
from collections import Counter
import trio_trace as trio
from trio_trace import sha,expect,thunk
import boot_leaf as leaf
import boot_firefox as base
from boot_firefox import prepare,identity,require,live_trace

MOZ=0x180000000
DRIVER=0x60010000
TLS=MOZ+0x52090
MAIN=MOZ+0x53640
MARKER=f'----------------\nIN: \n0x{DRIVER:x}:'.encode()
MODULES=(*trio.MODULES,(1,MOZ,'mozglue.dll',0x52090),(1,MOZ,'mozglue.dll',0x53640))
EXTRA={0x2a9,0x301,0x300,0x3d0,0x3d2,0x244,0x2ce,0x3f1,0x202,0x2f2,0x304,0x2b5,0x2ef}
EXTRA_BYTES={}

def validate_inputs(inputs,images):
    """Authenticate ordinary/delayed metadata, relocated slots and TLS.
    Derive this independently of the in-kernel compiler import table."""
    pes,staged=trio.validate_inputs(inputs,images)
    name='mozglue.dll'
    p=pes[MOZ]=identity.launch_graph.ReadOnlyPE(inputs/name)
    info=p.identity
    require(info['sha256']==prepare.LAUNCHER_CLOSURE[name][1] and info['image_base']==MOZ and
            info['image_bytes']==0xb9000 and info['entry_rva']==0x53640 and len(p.sections)==7 and
            p.descriptor(5)==(0xb8000,0x554) and p.descriptor(9)==(0x9ac90,40) and
            p.descriptor(12)==(0xaa578,0x8c0),'wrong Mozilla source layout')
    # Preferred base; no relocation arithmetic changes the immutable image.
    header,=p.n('I',p.opt+60)
    data=bytearray(info['image_bytes'])
    data[:header]=p.data[:header]
    for rva,_,n,disk,_ in p.sections:
        data[rva:rva+n]=p.data[disk:disk+n]
    require(sha(data)=='3f3b8f05c88c7ca0daf3feab953266ac9309ccdc7d982792d82875e97ec7418b',
            'changed staged Mozilla image')
    pos,size=p.descriptor(5)
    limit=pos+size
    prior=0
    pages={}
    relocations=set()
    while pos<limit:
        page,n=p.n('II',p.at(pos,8))
        require(page not in pages and n>=8 and not n%4 and pos+n<=limit,'bad Mozilla relocation page')
        pages[page]=0
        for offset in range(8,n,2):
            token,=p.n('H',p.at(pos+offset,2))
            if not token:
                require(offset==n-2,'interior relocation padding')
                continue
            rva=page+(token&4095)
            require(token>>12==10 and rva>prior and not rva%8 and not 0xaa578<=rva<0xaae38 and
                    any(start<=rva and rva+8<=start+min(raw,virt) and not flags&0x20000000
                        for start,virt,raw,_,flags in p.sections),'wrong Mozilla DIR64 site')
            ptr,=p.n('Q',p.at(rva,8))
            require(MOZ<=ptr<MOZ+len(data),'external Mozilla relocation target')
            pages[page]+=1
            prior=rva
            relocations.add(rva)
        pos+=n
    require(pages=={0x94000:3,0x96000:9,0x97000:306,0x98000:31,
                    0x99000:171,0x9a000:70,0xa2000:13,0xae000:41},'unexpected Mozilla fixups')
    config=p.at(*p.descriptor(10))
    table,n,flags=p.n('QQI',config+128)
    cookie,=p.n('Q',config+88)
    require(flags==0x500 and cookie==MOZ+0xae040 and n==553 and table==MOZ+0xa1bb4,
            'Mozilla guard metadata changed')
    fids=[MOZ+p.n('I',p.at(table-MOZ+4*j,4))[0] for j in range(n)]
    require(sorted(set(fids))==fids,'Mozilla GFID order changed')
    for addr in fids:
        leaf.signed_bytes(p,addr-MOZ,1)
    tls=p.n('QQQQII',p.at(*p.descriptor(9)))
    require(tls==(MOZ+0xb6000,MOZ+0xb6030,MOZ+0xae49c,MOZ+0xa24f8,0,0x400000) and
            p.n('QQ',p.at(0xa24f8,16))==(TLS,0) and
            images[name]['startup']['callbacks']==[TLS-MOZ],'unexpected static TLS')
    for entry in (TLS,MAIN):
        leaf.signed_bytes(p,entry-MOZ,1)
    rel,size=p.descriptor(13)
    expected=(('dbghelp.dll',0xae330,7),('oleaut32.dll',0xae370,1),('ole32.dll',0xae380,4),
              ('crypt32.dll',0xae3a8,11),('user32.dll',0xae408,2),('winmm.dll',0xae420,2))
    require(size==224 and not any(p.n('8I',p.at(rel+192,32))),'invalid delay directory')
    for i,(dll,slot,length) in enumerate(expected):
        attrs,lib,handle,table,names,bound,unload,time=p.n('8I',p.at(rel+32*i,32))
        require(attrs==1 and p.name(lib).lower()==dll and table==slot and
                handle==0xae300+8*i and not any((bound,unload,time)) and
                not struct.unpack_from('<Q',data,handle)[0] and
                not p.n('Q',p.at(table+8*length,8))[0] and not p.n('Q',p.at(names+8*length,8))[0],
                'unexpected delay descriptor')
        for j in range(length):
            target,=p.n('Q',p.at(table+8*j,8))
            symbol,=p.n('Q',p.at(names+8*j,8))
            require(table+8*j in relocations and
                    (symbol==(1<<63)+327 if i==1 else symbol<1<<32 and p.name(symbol+2)),
                    'missing original delay helper or identity')
            leaf.signed_bytes(p,target-MOZ,1)
    require(images[name]['normal_links']==dict(code=45,data=4,providers=186,missing=0,first='none'),
            'incomplete scheduled Mozilla links')
    staged.update(mozglue_sha256=info['sha256'],loaded_mozglue_sha256=sha(data),
                  mozglue_gfids=553,mozglue_dir64=len(relocations),mozglue_delay_slots=27,
                  mozglue_tls_template_bytes=48,mozglue_tls_callback=hex(TLS))
    return pes,staged

def support_bytes():
    allow={a:b for a,b in trio.support_bytes().items() if not trio.DRIVER<=a<trio.DRIVER+4096}
    parts=dict(EXTRA_BYTES)
    for i,(_,addr,_,_) in enumerate(MODULES):
        start=DRIVER+i*80
        parts[start]='ba01000000eb19'
        parts[start+16]='31d2eb0c'
        parts[start+32]='4883ec2848b9'+addr.to_bytes(8,'little').hex()+'4531c04531c9eb04'
        displacement=4096+8*i-(80*i+64)
        parts[start+58]='ff15'+displacement.to_bytes(4,'little').hex()+'89c34883c428b802000000cd80'
    for op in EXTRA:
        parts[thunk(op)]='b8'+op.to_bytes(4,'little').hex()+'cd80c3'
    allow.update({start+i:b for start,value in parts.items()for i,b in enumerate(bytes.fromhex(value))})
    return allow

def moz_entry(samples,start,attach,tls):
    address=TLS if tls else MAIN
    pcs=[row['RIP'] for row in samples]
    require(len(samples)>=6 and pcs.count(address)==1 and
            not (set(pcs)&(trio.ENTRIES|({MAIN} if tls else set()))),'wrong Mozilla entry path')
    expect(samples[0],RIP=start+(0 if attach else 16),RSP=0x6fffffd8)
    expect(samples[1],RIP=start+32,RSP=0x6fffffd8,RDX=int(attach))
    expect(samples[2],RIP=start+58,RSP=0x6fffffb0,RCX=MOZ,RDX=int(attach),R8=0,R9=0)
    expect(samples[3],RIP=address,RSP=0x6fffffa8,RCX=MOZ,RDX=int(attach),R8=0,R9=0)
    if tls:
        require(len(samples)==6,'unexpected static TLS side path')
        expect(samples[4],RIP=MOZ+0x520f5,RSP=0x6fffffa8)
        expect(samples[5],RIP=start+64,RSP=0x6fffffb0)
    else:
        expect(samples[4],RIP=MAIN+(28 if attach else 33),RSP=0x6fffff80)
    return dict(module='mozglue.dll',action='attach' if attach else 'detach',
                entry=hex(address),tls=tls,void_result=tls)

# These finite paths cover this release with the 512 MiB/1 vCPU TCG profile.
# They do not purport to describe other VM layouts, other releases or XUL.
SERVICE_ORDER={
    True:(0x3f9,0x3f9,0x2b0,0x3f8,0x3f7,0x3fa,0x2a9,0x301,0x300,0x3d0,0x3d2,0x244,0x3d0,
          0x3d2,0x2ce,0x3f1,0x300,0x202,0x2f2,0x3d0,0x3d2,0x244,0x3d0,0x3d2,0x2ce,0x304,
          0x300,0x2b5,0x3fa,0x2ef),
    False:(0x3fb,0x2b2)
}
MOZ_PATH={True:'1157432a32c2204809f72631da107f896c94141f612cffd725b8fa28eb23a4d0',
          False:'2fe5cbf31ca6b667fa1d34e525e3556e70fd86020802ff369954491faff8520e'}
MOZ_COUNTS={True:(38,30,1),False:(5,2,0)}

def moz_state(p,*,executable=False):
    cfg={MOZ+p.n('I',p.at(0xa1bb4+4*j,4))[0] for j in range(553)}
    entries=[p.n('Q',p.at(a,8))[0] for a in range(0xa2490,0xa24c8,8)]
    entries=[addr for addr in entries if addr]
    require(len(entries)==6 and set(entries+[TLS,MAIN])<=cfg and
            p.n('Q',p.at(0xa24e0,8))==(0,),'wrong signed initializer ranges')
    # Only the five-image profile installs a 33-byte EXE template before
    # mozglue. The next 8-byte-aligned static TLS slot is then +0x428.
    return dict(cfg=cfg,init=entries,exits=[],template=0x4c000428 if executable else 0x4c000400)

def callbacks(samples,attach,state):
    pcs=[r['RIP'] for r in samples]
    func=thunk(0x3f7 if attach else 0x3fb)
    require(pcs.count(func)==pcs.count(func+7)==1,'wrong Mozilla callback service count')
    a=pcs.index(func)
    b=pcs.index(func+7)
    sp=0x6ffffef8 if attach else 0x6fffff08
    if attach:
        expect(samples[a],RCX=MOZ+0xa2490,RDX=MOZ+0xa24c8,RSP=sp)
        targets=state['init']
    else:
        expect(samples[a],RCX=MOZ+0xae460,RSP=sp)
        targets=list(reversed(state['exits']))
    expect(samples[b],RSP=sp,RAX=0)
    returns=[j for j,pc in enumerate(pcs) if pc==trio.CRT_RETURN]
    require(len(returns)==len(targets)==(6 if attach else 2) and
            a<returns[0] and returns[-1]==b-1,'missing or repeated Mozilla initializer')
    for j,address in zip([a]+returns[:-1],targets):
        require(address in state['cfg'],'unguarded Mozilla callback')
        expect(samples[j+1],RIP=address,RSP=sp-48,RAX=0,RCX=0,RDX=0,R8=0,R9=0)
    for j in returns:
        expect(samples[j],RSP=sp-40)
    return len(returns)

def moz_dll(samples,start,attach,state):
    info=moz_entry(samples,start,attach,False)
    pcs=[row['RIP'] for row in samples]
    require(pcs.count(MOZ+0x53500)==1 and
            pcs.count(TLS)==pcs.count(trio.DISPATCH)==int(attach),'wrong Mozilla guard path')
    expect(samples[pcs.index(MOZ+0x53500)],RSP=0x6fffffa8,RCX=MOZ,RDX=int(attach),R8=0)
    expect(samples[-2],RIP=MOZ+0x53626,RSP=0x6fffff50)
    expect(samples[-1],RIP=start+64,RAX=1,RSP=0x6fffffb0)
    ops=[]
    for j,row in enumerate(samples[:-1]):
        pc=pcs[j]
        after=samples[j+1]
        if pc==trio.DISPATCH:
            # The CRT triggers DLL_THREAD_ATTACH on the current thread. This
            # is different from the two outer DLL_PROCESS_* notifications.
            expect(row,RAX=TLS,RCX=MOZ,RDX=2,R8=0,RSP=0x6ffffef8)
            expect(after,RIP=TLS,R11=TLS,R9=row['R9'],RAX=TLS,RCX=MOZ,RDX=2,R8=0,RSP=row['RSP'])
            require(pcs[j+2:j+6]==[MOZ+0x52095,MOZ+0x520bd,MOZ+0x520eb,MOZ+0x533c8],
                    'missing guarded thread initialization')
            expect(samples[j+3],RAX=state['template'],RSP=0x6ffffed0)
            expect(samples[j+5],RSP=0x6fffff00)
        if not (trio.THUNKS<=pc<trio.THUNKS+0x2000 and not pc%8):
            continue
        op=0x100+(pc-trio.THUNKS)//8
        require(row['RSP']%16==8,'misaligned Mozilla call')
        ops.append(op)
        if op in (0x3f7,0x3fb):
            continue
        expect(after,RIP=pc+7,RSP=row['RSP'])
        if op==0x3fa:
            expect(row,RCX=MOZ+0xae460,RSP=0x6ffffe98)
            expect(after,RAX=0)
            require(row['RDX'] in state['cfg'],'unprotected Mozilla destructor')
            state['exits'].append(row['RDX'])
        elif op==0x3f8:
            expect(row,RCX=MOZ+0xa24e0,RDX=MOZ+0xa24e8)
            expect(after,RAX=0)
        elif op==0x202:
            expect(after,RAX=0xffffffffffffffff)
        elif op==0x2f2:
            expect(row,RCX=0xffffffffffffffff,RDX=0x6ffffdd8,R8=0x6ffffdd0,R9=0x6ffffdc8,RSP=0x6ffffd88)
            expect(after,RAX=1)
        elif op==0x2ef:
            # This DLL has active static TLS, so disabling notifications must
            # fail honestly. Its signed DllMain itself subsequently succeeds.
            expect(row,RCX=MOZ)
            expect(after,RAX=0)
    require(tuple(ops)==SERVICE_ORDER[attach] and state['exits']==[MOZ+0x92900,MOZ+0x87f70],
            'Mozilla service or exit-registration order')
    count=callbacks(samples,attach,state)
    dispatches=pcs.count(trio.DISPATCH)
    calls=1+count+dispatches+len(ops)
    require(MOZ_COUNTS[attach]==(calls,len(ops),dispatches),'unaccounted Mozilla transitions')
    signature=sha(b''.join(struct.pack('<Q',v) for v in pcs))
    require(signature==MOZ_PATH[attach],'wrong signed Mozilla path: '+signature)
    return dict(**info,services=len(ops),callback_returns=count,guarded_dispatches=dispatches,
                thread_tls_callback=attach,total_transitions=calls,result=True,
                normalized_pc_sha256=signature,service_order=[hex(op) for op in ops])

def lifecycle(samples,pes):
    left=0
    calls=[]
    cpp=trio.cpp_state(pes[trio.CPP])
    moz=moz_state(pes[MOZ])
    for attach in (True,False):
        for i in ((0,1,2,3,4) if attach else (3,4,2,1,0)):
            start=DRIVER+80*i
            right=next((k+1 for k in range(left,len(samples)) if samples[k]['RIP']==start+64),0)
            require(right-left>=6,'missing DLL return at step '+str(i))
            segment=samples[left:right]
            if i<2:
                calls.append(leaf.signed_segment(segment,(leaf.M1,leaf.M2)[i],start,i,attach))
            elif i==2:
                calls.append(trio.signed_cpp(segment,start,attach,cpp))
            elif i==3:
                calls.append(moz_entry(segment,start,attach,True))
            else:
                calls.append(moz_dll(segment,start,attach,moz))
            left=right
    require(left==len(samples),'execution after final release')
    return calls

def check_trace(raw,pes,seeded):
    require(0<len(raw)<64*1024*1024,'invalid trace length')
    if not seeded:
        return dict(control=base.observed_trace(raw,True,False),signed_calls=0,
                    mozglue_entered=False,sha256=sha(raw))
    require(MARKER in raw,'missing four-DLL user driver')
    cut=raw.index(MARKER)
    control=base.observed_trace(raw[:cut],True,True)
    allow=support_bytes()
    samples,observed,resumed,identical=trio.records(raw[cut:].decode('ascii'),pes,allow,{MAIN,TLS})
    require(set(allow)<=observed,'incomplete driver or typed thunk translations')
    for addr in trio.ENTRIES|{MAIN,TLS}:
        require(set(range(addr,addr+28))<=observed,'incomplete signed entry block')
    calls=lifecycle(samples,pes)
    signed=[s['RIP'] for s in samples if s['RIP']>=MOZ]
    moz=[pc for pc in signed if pc<trio.CPP]
    return dict(control=control,cpl=3,nx_enabled=True,one_sealed_process=True,
        signed_calls=8,process_tls_calls=2,thread_tls_calls=1,lifecycle=calls,
        rf_resumes=resumed,unchanged_boundary_repeats=identical,
        distinct_signed_blocks=len(set(signed)),signed_block_samples=len(signed),
        verified_rx_bytes=sum(a>=MOZ for a in observed),sha256=sha(raw),
        mozglue_entered=True,mozglue_distinct_blocks=len(set(moz)),mozglue_samples=len(moz),
        mozglue_verified_bytes=sum(MOZ<=a<trio.CPP for a in observed),
        other_staged_pe_observed=False)
