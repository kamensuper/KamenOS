"""CPU verification for a bounded offline Firefox.exe startup probe.

Presence of signed code in the disc, a selected start PC, disassembly by the
translator or a line printed by the guest are all insufficient. Require
authenticated translated bytes AND register states on each side of the
actual private calls. Never treat a TLS callback as AddressOfEntryPoint or
the startup CRT as a browser window.
"""
import struct
import boot_firefox as base
import boot_leaf as leaf
import trio_trace as trio
import quad_trace as quad
from trio_trace import sha,expect,thunk
from boot_firefox import require
from exe_image import BASE,ENTRY,TLS,DRIVER,SLOTS,RANGES,targets

STARTS=(DRIVER,DRIVER+0x100,DRIVER+0x150)
DESTS=(ENTRY,*TLS)
LAUNCHER=BASE+0x20e40
TOP=0x70000000
INITIAL=TOP-40
BEFORE=INITIAL-40
AFTER=BEFORE-8
EXTRA_OPS={0x25b,0x313,0x3e4,0x3ed,0x3f4,0x3f5,0x3f6,0x3fc}

def core_bytes():
    parts={}
    for i,start in enumerate(STARTS):
        parts[start]='ba01000000eb19'
        parts[start+16]='31d2eb0c'
        parts[start+32]=('4883ec2831c931d24531c04531c9eb0a' if not i else
                         '4883ec2848b9'+BASE.to_bytes(8,'little').hex()+'4531c04531c9eb04')
        displacement=SLOTS+8*i-(start+64)
        parts[start+58]='ff15'+displacement.to_bytes(4,'little').hex()+'89c34883c428b802000000cd80'
    return {start+i:b for start,value in parts.items() for i,b in enumerate(bytes.fromhex(value))}

def support_bytes():
    allow=quad.support_bytes()
    allow.update(core_bytes())
    for op in EXTRA_OPS:
        require(0x100<=op<0x400,'unknown service')
        insn=b'\xb8'+op.to_bytes(4,'little')+b'\xcd\x80\xc3'
        allow.update({thunk(op)+i:b for i,b in enumerate(insn)})
    return allow

def pc_digest(samples):
    return sha(b''.join(struct.pack('<Q',s['RIP']) for s in samples))

def trace_prefix(raw,pes):
    require(quad.MARKER in raw,'missing four-DLL driver')
    cut=raw.index(quad.MARKER)
    calibration=base.observed_trace(raw[:cut],True,True)
    protected={quad.MAIN,quad.TLS,LAUNCHER,*DESTS}
    samples,observed,resumed,identical=trio.records(raw[cut:].decode('ascii'),pes,support_bytes(),protected)
    return (samples,observed,dict(control=calibration,cpl=3,nx_enabled=True,primary_teb=True,
            same_address_space=True,rf_resumes=resumed,unchanged_boundary_repeats=identical,
            sha256=sha(raw),normalized_pc_sha256=pc_digest(samples)))

def prerequisites(samples,pes):
    """The three runtime DLLs must have returned success and the real
    mozglue TLS and DllMain callbacks must have run before entering the EXE."""
    left=0
    calls=[]
    cpp=trio.cpp_state(pes[trio.CPP])
    moz=quad.moz_state(pes[quad.MOZ],executable=True)
    for i in range(5):
        start=quad.DRIVER+80*i
        right=next((k+1 for k in range(left,len(samples)) if samples[k]['RIP']==start+64),0)
        require(right-left>=6,'missing dependency return at step '+str(i))
        segment=samples[left:right]
        if i<2:
            calls.append(leaf.signed_segment(segment,(leaf.M1,leaf.M2)[i],start,i,True))
        elif i==2:
            calls.append(trio.signed_cpp(segment,start,True,cpp))
        elif i==3:
            calls.append(quad.moz_entry(segment,start,True,True))
        else:
            calls.append(quad.moz_dll(segment,start,True,moz))
        left=right
    require(not any(BASE<=s['RIP']<BASE+0x10a000 for s in samples[:left]),
            'executable ran before the dependency barrier')
    return left,calls

def driver(samples,observed,i):
    start=STARTS[i]
    image=BASE if i else 0
    require(len(samples)>=5 and
            set(range(start,start+7))|set(range(start+32,start+(54 if i else 48)))|
            set(range(start+58,start+64))<=observed,'incomplete user driver')
    expect(samples[0],RIP=start,RSP=INITIAL)
    expect(samples[1],RIP=start+32,RSP=INITIAL,RDX=1)
    expect(samples[2],RIP=start+58,RSP=BEFORE,RCX=image,RDX=int(bool(i)),R8=0,R9=0)
    expect(samples[3],RIP=DESTS[i],RSP=AFTER,RCX=image,RDX=int(bool(i)),R8=0,R9=0)
    return dict(driver=hex(start),call=hex(start+58),readonly_slot=hex(SLOTS+8*i),
                target=hex(DESTS[i]),initial_rsp=hex(INITIAL),callee_rsp=hex(AFTER))

def startup_tls(samples,observed,left):
    items=[]
    for i in (1,2):
        pc=STARTS[i]+64
        right=next((k+1 for k in range(left,len(samples)) if samples[k]['RIP']==pc),0)
        require(right-left>=6,'missing launch TLS return')
        part=samples[left:right]
        call=driver(part,observed,i)
        require(set(range(pc,pc+13))<=observed,'missing launch TLS return stub')
        expect(part[-1],RIP=pc,RSP=BEFORE)
        if i==1:
            # First callback probes through the TEB's StackLimit, touches only
            # committed stack, checks the per-load cookie and restores RSP.
            path=(0x34a80,0x3abf0,0x3ac30,0x34a8d,0x34aa7,0x34ab6,0x34acd)
            require([row['RIP']-BASE for row in part[3:-1]]==list(path),'wrong first TLS path')
            expect(part[4],RSP=AFTER-32,RAX=0x1830)
            expect(part[5],RSP=AFTER-48,RAX=0x1830)
            expect(part[6],RSP=AFTER-24,RAX=0x1830)
            frame=AFTER-24-0x1830
            expect(part[7],RSP=frame,RDX=1)
            expect(part[8],RSP=frame,RDX=1)
            cookie=part[7]['RAX']^frame
            require(cookie not in (0,0x2b992ddfa232) and cookie>>48==0 and
                    part[5]['R11']==0x6ff00000,'unseeded cookie or bad stack limit')
            expect(part[9],RSP=frame,RCX=cookie,RAX=cookie)
            required=((0x34a80,0x34aab),(0x34ab6,0x34ad8),(0x3abf0,0x3ac1a),(0x3ac30,0x3ac3e))
        else:
            require(len(part)==6,'unexpected second TLS path')
            expect(part[4],RIP=BASE+0x38185,RSP=AFTER,RDX=1)
            required=((0x38120,0x38125),(0x38185,0x38186))
        require(all(set(range(BASE+low,BASE+end))<=observed for low,end in required),
                'missing TLS or stack-probe bytes')
        items.append(dict(**call,returned=True,reason=1,void_result=True,return_pc=hex(pc),
                          normalized_pc_sha256=pc_digest(part)))
        left=right
    return left,items,cookie

def startup_main(part,observed,cookie):
    """Require the PE startup, original signed callee, actual cookie
    comparison, entry continuation, tail transfer, and next CRT call.
    Do not copy entropy or private machine registers into the report."""
    call=driver(part,observed,0)
    require(len(part)>=9 and [s['RIP']-BASE for s in part[3:9]]==
            [0x3aeb0,0x3aed0,0x3aeec,0x3aeb9,0x3ad30,0x38320],
            'missing protected EXE post-instruction states')
    expect(part[4],RSP=AFTER-48)
    expect(part[5],RSP=AFTER-104,RAX=cookie)
    complement=(1<<64)-1-cookie
    expect(part[6],RSP=AFTER-40,RAX=complement)
    expect(part[7],RSP=AFTER,RAX=complement)
    expect(part[8],RSP=AFTER-64,RCX=1)
    require(all(set(range(BASE+start,BASE+end))<=observed for start,end in
                [(0x3aeb0,0x3aec2),(0x3aed0,0x3aefc),(0x3ad30,0x3ad49)]),
            'incomplete startup or CRT entry bytes')
    return dict(**call,entry_bytes=18,entry_sha256=RANGES['entry'][3],
                stack_restored=True,tls_cookie_rechecked=True,crt_entry=hex(BASE+0x3ad30),
                crt_post_call=hex(BASE+0x38320))

def startup_bytes(observed):
    """Report signed executable ranges by actual *translated* byte set.
    No implied pixel output, page execution of all bytes or net traffic."""
    current=None
    intervals=[]
    for va in sorted(a for a in observed if BASE<=a<BASE+0x10a000):
        if current is None or va!=current[1]:
            current=[va,va+1]
            intervals.append(current)
        else:
            current[1]+=1
    return dict(unique_bytes=sum(end-start for start,end in intervals),
                rx_intervals=len(intervals),
                intervals_sha256=sha(b''.join(struct.pack('<QQ',*v) for v in intervals)))

# These are hand-audited observations of the fixed signed 157.0 startup,
# not a list of admitted imports. A service entry need not have returned.
EARLY=(0x3f8,0x3f4,0x3f5,0x3f6,0x3fc,0x3e4,0x2b0,0x25b,0x3ed,0x3f7,0x313)
E1='8083a35087e1004c4a41d55c5f801668c5b57ca06e1c686a76b6565facafd299'

def service_rows(rows):
    return [(j,0x100+(row['RIP']-trio.THUNKS)//8) for j,row in enumerate(rows)
            if trio.THUNKS<=row['RIP']<trio.THUNKS+0x1800 and row['RIP']%8==0]

def early_services(app,p,observed):
    """Prove the two return boundaries of the first initializer table,
    then the first callback of the second, right up to the filter call."""
    require(len(app)>=129 and pc_digest(app[:129])==E1,'changed initial CRT control flow')
    part=app[:129]
    fids=set(targets(p))
    services=service_rows(part)
    require(tuple(op for _,op in services)==EARLY,'wrong CRT service order')
    registry=dict(services)
    require(registry[37]==0x3f8 and registry[125]==0x3f7 and registry[128]==0x313,
            'unexpected application initialization services')
    for start,low,limit,functions in ((37,0x6da10,0x6da28,[(38,0x3ac40),(113,0x3ad00)]),
                                      (125,0x6d9e0,0x6d9f8,[(126,0x3ad10)])):
        expect(part[start],RSP=0x6fffff68,RCX=BASE+low,RDX=BASE+limit)
        raw=[p.n('Q',p.at(i,8))[0] for i in range(low,limit,8)]
        entries=[target for target in raw if target]
        require(len(entries)==2 and set(entries)<=fids,'wrong signed initializer table')
        for k,(row,target) in enumerate(functions):
            require(entries[k]==BASE+target,'substituted initializer')
            expect(part[row],RIP=entries[k],RSP=0x6fffff38,RCX=0,RDX=0,R8=0,R9=0,RAX=0)
    for index in (112,120):
        expect(part[index],RIP=trio.CRT_RETURN,RSP=0x6fffff40,RAX=0)
    expect(part[121],RIP=thunk(0x3f8)+7,RSP=0x6fffff68,RAX=0)
    expect(part[122],RIP=BASE+0x3ad91,RSP=0x6fffff70,RAX=0)
    results=(0,0,0x4e0b0008,0,0,0,2,0)
    for (j,op),ret in zip(services[1:9],results):
        require(part[j]['RSP']%16==8,'misaligned startup service')
        expect(part[j+1],RIP=thunk(op)+7,RSP=part[j]['RSP'],RAX=ret)
    for op,arg in ((0x3f4,1),(0x3f5,0x4000),(0x3fc,BASE+0x3b070),(0x3e4,1),
                   (0x2b0,BASE+0x755c0),(0x25b,0)):
        expect(part[next(j for j,k in services if k==op)],RCX=arg)
    # Verify the original RIP-relative LEA of the filter followed by the
    # tail jump through its particular ordinary read-only IAT slot.
    expect(part[127],RIP=BASE+0x3a7a0,RSP=0x6fffff08)
    addr=0x3a7a0
    code=leaf.signed_bytes(p,addr,14)
    handler=BASE+addr+7+struct.unpack_from('<i',code,3)[0]
    slot=addr+14+struct.unpack_from('<i',code,10)[0]
    names,=p.n('Q',p.at(slot,8))
    require(code[:3]==b'\x48\x8d\x0d' and code[7:10]==b'\x48\xff\x25' and
            handler==BASE+0x3a7c0 and handler in fids and slot==0x70150 and
            p.name(names+2)=='SetUnhandledExceptionFilter' and
            set(range(BASE+addr,BASE+addr+14))<=observed and
            set(range(thunk(0x313),thunk(0x313)+7))<=observed,'wrong filter stub, slot or callee')
    expect(part[128],RIP=thunk(0x313),RSP=0x6fffff08,RCX=handler)

def check_trace(raw,pes,seeded):
    require(0<len(raw)<64*1024*1024,'invalid trace length')
    if not seeded:
        return dict(control=base.observed_trace(raw,True,False),signed_calls=0,
                    firefox_exe=False,sha256=sha(raw))
    samples,observed,proof=trace_prefix(raw,pes)
    left,calls=prerequisites(samples,pes)
    first,items,cookie=startup_tls(samples,observed,left)
    app=samples[first:]
    entered=startup_main(app,observed,cookie)
    early_services(app,pes[BASE],observed)
    pcs=[row['RIP'] for row in samples]
    require(len(app)==129 and proof['normalized_pc_sha256']==
            '193d92378e1ffbf1ca5c26d7e6f6147c7e615bb4973e9cb3fedcc46b13523421' and
            pcs.count(ENTRY)==pcs.count(TLS[0])==pcs.count(TLS[1])==1 and
            pcs[-1]==thunk(0x313) and thunk(0x313)+7 not in observed and
            LAUNCHER not in observed and DRIVER+64 not in observed,
            'wrong first startup-stop boundary')
    ranges=startup_bytes(observed)
    require(ranges==dict(unique_bytes=1205,rx_intervals=51,
             intervals_sha256='7019e851e4de7e20a889770bdf1ba36c4b88135d756b00ff5fd760367cd033fe'),
            'different signed executable translations')
    for addr in trio.ENTRIES|{quad.MAIN,quad.TLS}:
        require(set(range(addr,addr+28))<=observed,'missing original dependency block')
    actual=[pc for pc in pcs if BASE<=pc<BASE+0x10a000]
    return dict(**proof,signed_calls=4,dependency_activations=calls,firefox_exe=True,
        executable_tls=items,entry=entered,application_main=False,
        executable_ranges=ranges,executable_block_samples=len(actual),
        executable_distinct_blocks=len(set(actual)),crt_callbacks_returned=2,
        transitions=13,service_entries=len(EARLY),service_order=[hex(v) for v in EARLY],
        blocked_service='SetUnhandledExceptionFilter',blocked_op='0x313',
        entry_returned=False,browser_window=False)
