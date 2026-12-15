"""Read-only proof for KamenOS' three-DLL runtime probe.

None of this module treats a launcher log as evidence of executing an
instruction: check_trace compares the machine records with the independently
authenticated PE files, verifies the CPL3 frames, and compares the *returned*
states as well. These are compiler runtimes, not Firefox or mozglue entry.
"""
from collections import Counter
import hashlib
import re
import struct
import boot_leaf as leaf
import boot_firefox as base
from boot_firefox import prepare,identity,require,live_trace

DRIVER = 0x6000e000
CPP = 0x181000000
MODULES = ((3,*leaf.M1[:3]),(4,*leaf.M2[:3]),(2,CPP,'msvcp140.dll',0x60710))
ENTRIES = {addr+entry for _,addr,_,entry in MODULES}
THUNKS = 0x60001000
CRT_RETURN = 0x4e0e0000
DISPATCH = 0x60007020
CPP_SUPPORT = {CRT_RETURN:'4189c2b8ff030000cd80',DISPATCH:'4989c3b811040000cd80'}
CPP_ATTACH = {
    0x3f9:2, 0x2b0:1, 0x3f8:1, 0x241:1, 0x242:1, 0x3f7:1, 0x3db:8,
    0x3fa:44, 0x220:12, 0x3b2:39, 0x263:42, 0x2ae:1, 0x3b5:7,
    0x264:42, 0x22b:4, 0x265:6, 0x262:3, 0x25f:5, 0x3b3:3,
    0x261:3, 0x25d:5, 0x25e:2, 0x2ad:2
}
CPP_DETACH = {0x3fb:1,0x3b5:39,0x2af:1,0x263:2,0x264:2,0x3df:8,0x2b2:1}
CPP_SERVICES = set(CPP_ATTACH)|set(CPP_DETACH)
CPP_COUNTS = {True:(357,235,64),False:(133,54,34)}
CPP_ORDER = {True:'e68ebd40f32b41ae241a973d85163ce0a64adc36f3efb7ca559cc4fd647ff9d0',
             False:'e57c8394a5085676dc4d77b8171beb0b7cf212f497bccf5031bd4b0aa9253574'}

def sha(buf):
    return hashlib.sha256(buf).hexdigest()

def validate_inputs(inputs, images):
    """Independently reconstruct the staged third image and its metadata.

    General-launch namespace coverage and the private trio's binding are
    distinct. A general-launch unresolved import is not counted as resolved
    simply because the isolated trio can supply that name.
    """
    pes={addr:identity.launch_graph.ReadOnlyPE(inputs/name) for _,addr,name,_ in MODULES}
    for _,addr,name,entry in MODULES:
        info=pes[addr].identity
        require(info['entry_rva']==entry and info['sha256']==prepare.LAUNCHER_CLOSURE[name][1],
                'different compiler runtime '+name)
    leaf.pair_line(images,pes[leaf.M2[0]])
    require(images[leaf.M1[1]]['normal_links']['providers']==35,'typed leaf is incomplete')
    pe=pes[CPP]
    original=pe.identity['image_base']
    require(original==0x180000000 and pe.identity['image_bytes']==0x9d000 and len(pe.sections)==6
            and pe.descriptor(5)==(0x9c000,2088) and pe.descriptor(12)==(0x63000,0x638),
            'wrong C++ image layout')
    header,=pe.n('I',pe.opt+60)
    staged=bytearray(pe.identity['image_bytes'])
    staged[:header]=pe.data[:header]
    for rva,_,n,disk,_ in pe.sections:
        staged[rva:rva+n]=pe.data[disk:disk+n]
    reloc,size=pe.descriptor(5)
    limit=reloc+size
    prior=0
    pages={}
    while reloc<limit:
        page,n=pe.n('II',pe.at(reloc,8))
        require(page not in pages and n>=8 and not n%4 and reloc+n<=limit,'bad relocation page')
        pages[page]=0
        for offset in range(8,n,2):
            token,=pe.n('H',pe.at(reloc+offset,2))
            if not token:
                require(offset==n-2,'interior relocation padding')
                continue
            rva=page+(token&4095)
            require(token>>12==10 and rva>prior and not rva%8 and not 0x63000<=rva<0x63638
                    and any(start<=rva and rva+8<=start+min(raw,virt) and not flags&0x20000000
                            for start,virt,raw,_,flags in pe.sections),'invalid C++ DIR64')
            ptr,=pe.n('Q',pe.at(rva,8))
            require(original<=ptr<original+len(staged),'external relocation pointer')
            struct.pack_into('<Q',staged,rva,CPP+ptr-original)
            pages[page]+=1
            prior=rva
        reloc+=n
    require(pages=={0x63000:63,0x65000:258,0x66000:118,0x67000:350,0x68000:99,0x92000:65,0x93000:60}
            and sha(staged)=='cb25ee72f09f74e15540ce20d5682f6333cf2e302afd229d7daa04c0b2332d5d',
            'changed C++ private relocation image')
    config=pe.at(*pe.descriptor(10))
    flags,=pe.n('I',config+144)
    cookie,=pe.n('Q',config+88)
    require(flags==0x10417500 and cookie==original+0x927c0,'wrong compiler protections')
    for off,count,distribution in ((128,1209,{0:401,2:808}),(264,145,{0:145})):
        table,n=pe.n('QQ',config+off)
        require(n==count,'wrong control/continuation count')
        rows=[pe.n('IB',pe.at(table-original+5*j,5)) for j in range(n)]
        require(Counter(mask for _,mask in rows)==distribution and
                sorted({a for a,_ in rows})==[a for a,_ in rows],'invalid protected target layout')
        for rva,_ in rows:
            leaf.signed_bytes(pe,rva,1)
    ordinary=list(pe.ordinary())
    digest=sha(''.join(f'{dll}!{sym}\n' for dll,sym in ordinary).encode('ascii'))
    require(len(ordinary)==len(set(ordinary))==185 and
            digest=='2e9d2491dafafbc7f9226550b18aed9d98760ab4490530b4d548333ee3c99b1b',
            'C++ dependency set changed')
    exports={name:pes[addr].exports() for _,addr,name,_ in MODULES[:2]}
    direct=Counter()
    for dll,symbol in ordinary:
        if dll in exports:
            require(exports[dll].get(symbol,(None,))[0]=='code','non-code C++ dependency')
            direct[dll]+=1
    require(direct=={leaf.M1[1]:17,leaf.M2[1]:1},'C++ direct dependency mismatch')
    return pes,dict(loaded_msvcp_sha256=sha(staged),msvcp_import_sha256=digest,msvcp_dir64=sum(pages.values()),
                    msvcp_direct=sum(direct.values()),msvcp_external=len(ordinary)-sum(direct.values()),
                    msvcp_gfid_rows=1209,msvcp_eh_rows=145)

def thunk(op):
    return THUNKS+(op-0x100)*8

def support_bytes():
    parts={0x4e220000:'4189c2b8c8020000cd80'}
    for i,(_,addr,_,_) in enumerate(MODULES):
        start=DRIVER+i*80
        parts[start]='ba01000000eb19'
        parts[start+16]='31d2eb0c'
        parts[start+32]='4883ec2848b9'+addr.to_bytes(8,'little').hex()+'4531c04531c9eb04'
        displacement=4096+8*i-(80*i+64)
        parts[start+58]='ff15'+displacement.to_bytes(4,'little').hex()+'89c34883c428b802000000cd80'
    for op in (0x3db,0x2c1,0x2c4,0x2c2,0x3df,*CPP_SERVICES):
        parts[thunk(op)]='b8'+op.to_bytes(4,'little').hex()+'cd80c3'
    parts.update(CPP_SUPPORT)
    return {start+i:b for start,value in parts.items() for i,b in enumerate(bytes.fromhex(value))}

ADDRESS=re.compile(r'^0x([0-9a-fA-F]+):\s+((?:[0-9a-f]{2}(?: |$))+)')
FLAGS=re.compile(r'\bRFL=([0-9a-fA-F]+) ')
RECORD=re.compile(r'(?m)(?=^RAX=)')
MARKER=f'----------------\nIN: \n0x{DRIVER:x}:'.encode()

def records(text,pes,allow,additional_entries=()):
    """Validate all translated bytes, including wrapped instruction lines.

    TCG records before a TB executes. An IRQ can re-log an unchanged frame
    or a frame identical except for RF becoming set. At a DllMain entry
    require the latter; at internal boundaries keep exact hardware-state
    matches. CCS/CCD/CCO are TCG's lazy flags, not architectural registers.
    An actual loop with a changed counter is never treated as a resume.
    """
    observed=set()
    starts=set()
    samples=[]
    previous=None
    resumed=0
    identical=0
    for block in RECORD.split(text):
        if block.startswith('RAX='):
            item=live_trace._record(block)
            pc=item['RIP']
            require(pc in starts,'CPU sample without prior block translation: '+hex(pc))
            state=block.partition('CCS=')[0]
            m=FLAGS.search(state)
            require(m and 'CCS=' in block and state.count('RFL=')==1,'malformed register image')
            flags=int(m[1],16)
            rf=False
            if previous is not None and flags&0x10000:
                clean=state[:m.start(1)]+format(flags^0x10000,'0'+str(len(m[1]))+'x')+state[m.end(1):]
                rf=clean==previous and samples[-1]==item
            if rf:
                resumed+=1
            elif pc not in ENTRIES and pc not in additional_entries and state==previous and samples[-1]==item:
                identical+=1
            else:
                samples.append(item)
            previous=state
        beginning=False
        for line in block.splitlines():
            if line=='IN: ':
                beginning=True
            if not line.startswith('0x'):
                continue
            match=ADDRESS.match(line)
            require(match,'malformed address/byte line')
            va=int(match[1],16)
            data=bytes.fromhex(match[2])
            require(1<=len(data)<=8,'invalid translated byte count')
            if beginning:
                starts.add(va)
                beginning=False
            addr=va & ~0xffffff
            if addr in pes:
                require(leaf.signed_bytes(pes[addr],va-addr,len(data))==data,
                        'different original PE bytes: '+hex(va))
            else:
                require(all(allow.get(va+j)==byte for j,byte in enumerate(data)),
                        'unadmitted support bytes, driver, or PE: '+hex(va))
            observed.update(range(va,va+len(data)))
    require(len(samples)+resumed+identical==text.count('RIP=')==text.count('RAX=') and
            len({s['CR3'] for s in samples})==1,'wrong process context')
    return samples,observed,resumed,identical

def expect(row, **expected):
    require(all(row.get(k)==v for k,v in expected.items()),
            'unexpected ABI register state at '+hex(row['RIP'])+': expected '+str(expected))

def signed_cpp(samples,start,attach,transaction):
    pcs=[row['RIP'] for row in samples]
    require(len(samples)>=8 and pcs.count(CPP+0x60710)==1 and
            not (set(pcs)&(ENTRIES-{CPP+0x60710})),'missing or extra DllMain')
    expect(samples[0],RIP=start+(0 if attach else 16),RSP=0x6fffffd8)
    expect(samples[1],RIP=start+32,RSP=0x6fffffd8,RDX=int(attach))
    expect(samples[2],RIP=start+58,RSP=0x6fffffb0,RCX=CPP,RDX=int(attach),R8=0,R9=0)
    expect(samples[3],RIP=CPP+0x60710,RSP=0x6fffffa8,RCX=CPP,RDX=int(attach),R8=0,R9=0)
    expect(samples[4],RIP=CPP+0x60710+(28 if attach else 33),RSP=0x6fffff80)
    require(pcs.count(CPP+0x605d0)==1,'wrong C++ entry handoff')
    expect(samples[pcs.index(CPP+0x605d0)],RSP=0x6fffffa8,RCX=CPP,RDX=int(attach),R8=0)
    expect(samples[-2],RIP=CPP+0x606f6)
    expect(samples[-1],RIP=start+64,RAX=1,RSP=0x6fffffb0)
    info=cpp_callbacks(samples,attach,transaction)
    return dict(module=MODULES[2][2],entry=hex(CPP+0x60710),action='attach' if attach else 'detach',
                result=True,signed_block_samples=sum(pc>=CPP for pc in pcs),**info)

def check_trace(raw,pes,seeded):
    require(0<len(raw)<64*1024*1024,'invalid trace length')
    if not seeded:
        return dict(control=base.observed_trace(raw,True,False),signed_calls=0,sha256=sha(raw))
    require(MARKER in raw,'missing user driver')
    cut=raw.index(MARKER)
    control=base.observed_trace(raw[:cut],True,True)
    allow=support_bytes()
    samples,observed,resumed,identical=records(raw[cut:].decode('ascii'),pes,allow)
    require(set(allow)<=observed,'incomplete driver or typed thunk translations')
    for addr in ENTRIES:
        require(set(range(addr,addr+28))<=observed,'incomplete signed entry block')
    left=0
    calls=[]
    transaction=cpp_state(pes[CPP])
    for attach in (True,False):
        for i in ((0,1,2) if attach else (2,1,0)):
            start=DRIVER+80*i
            right=next((k+1 for k in range(left,len(samples)) if samples[k]['RIP']==start+64),0)
            require(right-left>=6,'driver did not regain control')
            segment=samples[left:right]
            if i<2:
                calls.append(leaf.signed_segment(segment,(leaf.M1,leaf.M2)[i],start,i,attach))
            else:
                calls.append(signed_cpp(segment,start,attach,transaction))
            left=right
    require(left==len(samples),'execution after final signed release')
    signed=[s['RIP'] for s in samples if s['RIP']>=CPP]
    return dict(control=control,cpl=3,nx_enabled=True,one_sealed_process=True,
        signed_calls=len(calls),lifecycle=calls,rf_resumes=resumed,unchanged_boundary_repeats=identical,
        distinct_signed_blocks=len(set(signed)),signed_block_samples=len(signed),
        verified_rx_bytes=sum(a>=CPP for a in observed),sha256=sha(raw),
        other_staged_pe_observed=False)

def cpp_state(pe):
    """Derive valid constructor and CFG target addresses from the original."""
    origin=pe.identity['image_base']
    table,n=pe.n('QQ',pe.at(pe.descriptor(10)[0]+128,16))
    targets={CPP+pc for pc,tag in (pe.n('IB',pe.at(table-origin+j*5,5))
                                  for j in range(n)) if not tag}
    def entries(first,last,expected):
        words=[pe.n('Q',pe.at(i,8))[0] for i in range(first,last,8)]
        addresses=[CPP+v-origin for v in words if v]
        require(len(addresses)==expected and set(addresses)<=targets,'invalid original initializer')
        return addresses
    return dict(targets=targets,init_e=entries(0x63840,0x63850,1),init=entries(0x63670,0x63838,56),
                exits=[],heap={},locks=set())

def verify_callbacks(samples,transaction,op,begin,end,sequence):
    """A callback is more than a jump: prove entry, caller stack, continuation,
    original table order and restoration of the suspended Win64 service frame."""
    trampoline=thunk(op)
    pcs=[row['RIP'] for row in samples]
    require(pcs.count(trampoline)==pcs.count(trampoline+7)==1,'missing initializer service')
    first=pcs.index(trampoline)
    last=pcs.index(trampoline+7)
    sp=0x6fffff08 if op==0x3fb else 0x6ffffef8
    expect(samples[first],RCX=CPP+begin,RSP=sp)
    if end:
        expect(samples[first],RDX=CPP+end)
    expect(samples[last],RSP=sp,RAX=0)
    continuations=[j for j in range(first+1,last) if pcs[j]==CRT_RETURN]
    require(sequence and len(continuations)==len(sequence) and continuations[-1]==last-1,
            'missing or repeated initializer return')
    for j,address in zip([first]+continuations[:-1],sequence):
        require(address in transaction['targets'],'suppressed or unguarded callback')
        expect(samples[j+1],RIP=address,RSP=sp-48,RAX=0,RCX=0,RDX=0,R8=0,R9=0)
    for j in continuations:
        expect(samples[j],RSP=sp-40)
    return len(continuations)

def cpp_callbacks(samples,attach,transaction):
    pcs=[row['RIP'] for row in samples]
    calls,expected,dispatches=CPP_COUNTS[attach]
    service_counts=Counter()
    heap=transaction['heap']
    exits=transaction['exits']
    locks=transaction['locks']
    allocated=freed=tail_free=0
    for j,row in enumerate(samples[:-1]):
        pc=pcs[j]
        following=samples[j+1]
        if pc==DISPATCH:
            require(row['RAX'] in transaction['targets'],'non-GFID or suppressed dispatch')
            expect(following,RIP=row['RAX'],R11=row['RAX'],
                   **{key:row[key] for key in ('RAX','RCX','RDX','R8','R9','RSP')})
            continue
        if not (THUNKS<=pc<THUNKS+0x2000 and not pc%8):
            continue
        op=0x100+(pc-THUNKS)//8
        service_counts[op]+=1
        require(op in CPP_SERVICES and row['RSP']%16==8,'unsupported or misaligned service call')
        if op in (0x3f7,0x3f8,0x3fb):
            continue
        expect(following,RIP=pc+7,RSP=row['RSP'])
        if op==0x2ae:
            expect(row,RCX=CPP+0x17100)
            require(following['RAX'] and following['RAX']!=row['RCX'],'pointer was not encoded')
            transaction['encoded']=following['RAX']
        elif op==0x2af:
            expect(row,RCX=transaction['encoded'])
            expect(following,RAX=CPP+0x17100)
        elif op==0x3fa:
            expect(row,RCX=CPP+0x952e0)
            expect(following,RAX=0)
            require(row['RDX'] in transaction['targets'] and row['RDX'] not in exits,
                    'bad onexit registration')
            exits.append(row['RDX'])
        elif op in (0x3b2,0x3b3):
            size=row['RCX']*(row['RDX'] if op==0x3b3 else 1)
            address=following['RAX']
            require(size and address%16==0 and 0x44010000<=address<address+size<=0x44020000
                    and not any(address<a+n and a<address+size for a,n in heap.items()),
                    'aliased or invalid C++ heap allocation')
            heap[address]=size
            allocated+=1
        elif op==0x3b5:
            address=row['RCX']
            if address:
                require(address in heap,'free of untracked allocation')
                if pcs[j+2]==CRT_RETURN:
                    require(not attach and heap[address]==row['RDX']==16 and row['RSP']==0x6ffffed8
                            and pcs[j-4] in (CPP+0x1aa18,CPP+0x18ec8,CPP+0x70c8)
                            and pcs[j-3:j]==[CPP+0x5f8e0,CPP+0x60750,CPP+0x609bc],
                            'unexpected destructor tail invocation')
                    tail_free+=1
                del heap[address]
                freed+=1
            expect(following,RAX=0)
        elif op==0x3db:
            require(row['RCX'] not in locks and CPP+0x92000<=row['RCX']<CPP+0x96000,
                    'bad critical section object')
            expect(row,RDX=4000,R8=0)
            expect(following,RAX=1)
            locks.add(row['RCX'])
        elif op==0x3df:
            require(row['RCX'] in locks,'release of missing critical section')
            locks.remove(row['RCX'])
    require(service_counts==(CPP_ATTACH if attach else CPP_DETACH) and sum(service_counts.values())==expected,
            'wrong C++ service counts: '+str(dict(service_counts)))
    require(pcs.count(DISPATCH)==dispatches,'wrong C++ guarded dispatches')
    require(len(exits)==44,'wrong registration count')
    if attach:
        count=verify_callbacks(samples,transaction,0x3f8,0x63840,0x63850,transaction['init_e'])
        count+=verify_callbacks(samples,transaction,0x3f7,0x63670,0x63838,transaction['init'])
    else:
        count=verify_callbacks(samples,transaction,0x3fb,0x952e0,0,list(reversed(exits)))
    require(count==pcs.count(CRT_RETURN) and calls==count+dispatches+expected+1,
            'unaccounted runtime transitions')
    # A full normalized PC digest catches reordered or inserted blocks that
    # aggregate counts would miss. It supplements (not replaces) signed PE
    # bytes, profile scoping, return checks, callback tables and ABI validation.
    signature=sha(b''.join(struct.pack('<Q',v) for v in pcs))
    # The quad uses the exact same three runtime drivers at a different
    # page. The full signatures bind those four changed user-mode PCs too.
    order=CPP_ORDER
    if pcs[0]==0x600100a0+(0 if attach else 16):
        order={True:'e22f5aae8928b7b3ea15488df2dee37edb6fbba9bc0e328148231ab8bf578236',
               False:'a7fe5cf662ee1d69c152442f10bc4178a3093d8cb5244ecbb7ddf8e6b4b1f800'}
    require(signature==order[attach],'wrong signed path: '+signature)
    require((allocated,freed,tail_free,len(locks),len(heap))==
            ((42,7,0,8,35) if attach else (0,35,12,0,0)),
            'owned resources did not close in the expected phase')
    return dict(services=expected,api_counts={hex(op):n for op,n in service_counts.items()},
                guarded_dispatches=dispatches,callback_returns=count,total_transitions=calls,
                allocations=allocated,deallocations=freed,tails_to_free=tail_free,
                locks_still_owned=len(locks),live_heap_blocks=len(heap),normalized_pc_sha256=signature)
