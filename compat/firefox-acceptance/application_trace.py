"""Checked startup through the launcher's signed 157.0 application main.

Both principal signatures are fixed, not inferred from the candidate log.
This stop occurs during native-process detection. It is not Gecko, a tab,
a clean EXE return or a public browser launch. Raw traces stay local.
"""
import struct
import boot_leaf as leaf
import boot_firefox as base
import quad_trace as quad
import trio_trace as trio
import exe_trace as entry
from exe_image import BASE,ENTRY,TLS,DRIVER,targets
from exe_trace import LAUNCHER,expect,thunk,require,sha

EXTRA={0x1d2,0x1d3,0x1d4,0x1d5,0x1d6,0x1d8,0x1d9,0x1db,0x1dc,0x1de,0x1ee,0x1f4,0x1fa,
       0x204,0x208,0x219,0x245,0x247,0x24a,0x24b,0x290,0x291,0x2aa,0x2d8,0x38b,0x38d,
       0x393,0x396,0x397,0x3a0,0x3b0,0x3ba,0x3c5,0x3d7,0x3da,0x3dc,0x3de,0x3e2,0x3e3,0x3ef}
# (signed name RVA, signed slot RVA, module identity, selector, actual returns)
LATE={
    'RegCreateKeyExW':(0x6e0f8,0x75388,0x4e134000,0x1d8,[0]),
    'RegQueryValueExW':(0x6e158,0x753b0,0x4e134000,0x1db,[2,2,2]),
    'RegDeleteValueW':(0x6e10a,0x75390,0x4e134000,0x1fa,[2,2,2]),
    'RegSetValueExW':(0x6e16c,0x753b8,0x4e134000,0x1dc,[0]),
    'RegGetValueW':(0x6e138,0x753a0,0x4e134000,0x1d9,[2]),
    'SHGetKnownFolderPath':(0x6e34c,0x754a8,0x4e137000,0x1ee,[0x80004001]),
    'CoTaskMemFree':(0x6e2ea,0x75478,0x4e136000,0x1f4,[0])
}

def support_bytes():
    allow=entry.support_bytes()
    for op in EXTRA:
        insn=b'\xb8'+op.to_bytes(4,'little')+b'\xcd\x80\xc3'
        allow.update({thunk(op)+i:b for i,b in enumerate(insn)})
    return allow

def read(raw,pes):
    require(quad.MARKER in raw,'missing four-DLL driver')
    cut=raw.index(quad.MARKER)
    calibration=base.observed_trace(raw[:cut],True,True)
    protected={quad.MAIN,quad.TLS,LAUNCHER,ENTRY,*TLS}
    samples,observed,resumed,identical=trio.records(raw[cut:].decode('ascii'),pes,support_bytes(),protected)
    return (samples,observed,dict(control=calibration,cpl=3,nx_enabled=True,primary_teb=True,
            same_address_space=True,rf_resumes=resumed,unchanged_boundary_repeats=identical,
            sha256=sha(raw),normalized_pc_sha256=entry.pc_digest(samples)))

def signed_application(p):
    # The signed startup calls this function after the runtime has produced
    # argc, argv and envp. Verify its entire function range and the actual
    # caller's relative target before checking individual CPU states.
    pos,size=p.descriptor(3)
    functions=[p.n('3I',p.at(pos+j,12)) for j in range(0,size,12)]
    start,end,unwind=(0x20e40,0x24a3f,0x72eb0)
    digest=sha(leaf.signed_bytes(p,start,end-start))
    require((start,end,unwind) in functions and
            digest=='5fce96bb0450e2229e7b8f9067fe8e73446c15f79e8f4e32b829c95e099aff14',
            'changed original application function')
    call=leaf.signed_bytes(p,0x3ae3a,5)
    require(call[0]==0xe8 and 0x3ae3f+struct.unpack_from('<i',call,1)[0]==start,
            'different signed call target')
    first=leaf.signed_bytes(p,0x20e85,6)
    slot=0x20e8b+struct.unpack_from('<i',first,2)[0]
    require(first[:2]==b'\xff\x15' and slot==0x6ff08 and
            p.name(p.n('Q',p.at(slot,8))[0]+2)=='GetEnvironmentVariableW' and
            p.data[p.at(0x6d1ea):p.at(0x6d1ea)+10]=='PATH\x00'.encode('utf-16le'),
            'different first environment query')
    return dict(caller=hex(BASE+0x3ae3a),target=hex(BASE+start),
                end_exclusive=hex(BASE+end),function_sha256=digest)

def main_entry(app,pes,observed,cookie):
    require(len(app)>198,'missing original application main')
    p=pes[BASE]
    info=signed_application(p)
    entry.early_services(app,p,observed)
    expect(app[129],RIP=thunk(0x313)+7,RAX=0,RSP=0x6fffff08)
    expect(app[130],RIP=BASE+0x3ad19,RSP=0x6fffff10)
    # The signed first initializer tail-calls _set_new_mode(0), whose RET
    # must restore the specific live initializer continuation. Do not count
    # the continuation itself as an API or an additional initializer.
    expect(app[132],RIP=BASE+0x3ad1e)
    expect(app[133],RIP=BASE+0x62100)
    expect(app[134],RIP=thunk(0x3b0),RSP=0x6fffff38,RCX=0)
    expect(app[135],RIP=thunk(0x3b0)+7,RSP=0x6fffff38,RAX=0)
    expect(app[136],RIP=trio.CRT_RETURN,RSP=0x6fffff40)
    expect(app[137],RIP=BASE+0x17800,RSP=0x6fffff38,RCX=0,RDX=0,R8=0,R9=0)
    expect(app[141],RIP=thunk(0x3fc),RCX=BASE+0x3fc50)
    expect(app[142],RIP=thunk(0x3fc)+7,RAX=0)
    expect(app[145],RIP=trio.CRT_RETURN,RSP=0x6fffff40)
    expect(app[146],RIP=thunk(0x3f7)+7,RSP=0x6fffff68,RAX=0)
    expect(app[147],RIP=BASE+0x3adb2,RSP=0x6fffff70)
    require(p.n('Q',p.at(0x6d9f0,8))==(BASE+0x17800,) and BASE+0x3fc50 in targets(p),
            'wrong second constructor or destructor')
    # This is the guarded thread initialization callback from the startup
    # code. It is not a replay of the preceding DLL_PROCESS_ATTACH event.
    expect(app[173],RIP=trio.DISPATCH,RCX=0,RDX=2,R8=0,RAX=TLS[1],RSP=0x6fffff68)
    expect(app[174],RIP=TLS[1],RCX=0,RDX=2,R8=0,RAX=TLS[1],R11=TLS[1],RSP=0x6fffff68)
    expect(app[175],RIP=BASE+0x38125)
    expect(app[176],RIP=BASE+0x3814d,RAX=0x4c000400,RSP=0x6fffff40)
    expect(app[178],RIP=BASE+0x3adfb,RAX=0x4c000400,RSP=0x6fffff70)
    for j,op,ret in ((183,0x3ef,0x4e0b1000),(187,0x3e3,0x4e090010),(191,0x3e2,0x4e090000)):
        expect(app[j],RIP=thunk(op),RSP=0x6fffff68)
        expect(app[j+1],RIP=thunk(op)+7,RSP=0x6fffff68,RAX=ret)
    expect(app[193],RIP=BASE+0x3ae32,RSP=0x6fffff70,RAX=0x4e090000)
    expect(app[194],RIP=LAUNCHER,RCX=4,RDX=0x4e090850,R8=0x4e0b1000,RSP=0x6fffff68)
    expect(app[195],RIP=thunk(0x208),RCX=BASE+0x6d1ea,RDX=0,R8=0,RSP=0x6ffff388)
    require(app[195]['RAX']==(cookie^0x6ffff390),'different application cookie')
    expect(app[196],RIP=thunk(0x208)+7,RAX=0,RSP=0x6ffff388)
    expect(app[197],RIP=BASE+0x20e8b,RAX=0,RSP=0x6ffff390)
    require(all(set(range(BASE+start,BASE+end))<=observed for start,end in
                [(0x3ae32,0x3ae3f),(0x20e40,0x20e93)]),'incomplete signed main or call')
    return dict(**info,argc=4,argv_and_envp_checked=True,guarded_thread_tls=True,
                first_service='GetEnvironmentVariableW',first_service_returned=True)

def dispatches(app,pes):
    dispatch=[j for j,s in enumerate(app) if s['RIP']==trio.DISPATCH]
    require(dispatch==[173,2736],'different guarded application callbacks')
    for j,target in zip(dispatch,(TLS[1],quad.MOZ+0x1540)):
        cfg=(targets(pes[BASE]) if j==173 else quad.moz_state(pes[quad.MOZ],executable=True)['cfg'])
        require(target in cfg and app[j]['RAX']==target,'unknown guarded target')
        expect(app[j+1],RIP=target,R11=target,
               **{k:app[j][k] for k in ('RAX','RCX','RDX','R8','R9','RSP')})
    return [hex(app[j]['RAX']) for j in dispatch]

def late_calls(app,p):
    """Match each dynamic resolution against its authentic signed name,
    original read-only descriptor, exact typed entry and actual return.
    In particular, SHGetKnownFolderPath reports E_NOTIMPL in this build."""
    services=entry.service_rows(app)
    lookups=[j for j,op in services if op==0x242 and app[j]['RCX']!=trio.THUNKS]
    require(len(lookups)==len(LATE),'unexpected late binding count')
    pos,size=p.descriptor(13)
    proof=[]
    for j,(symbol,(name,slot,module,op,returns)) in zip(lookups,LATE.items()):
        dll={0x4e134000:'advapi32.dll',0x4e137000:'shell32.dll',0x4e136000:'ole32.dll'}[module]
        matches=0
        for i in range(size//32-1):
            _,lib,_,table,names,_,_,_=p.n('8I',p.at(pos+32*i,32))
            if p.name(lib).lower()!=dll or slot<table:
                continue
            lookup,=p.n('Q',p.at(names+slot-table,8))
            matches+=int(lookup+2==name and p.name(name)==symbol)
        require(matches==1,'wrong signed delay name')
        expect(app[j],RCX=module,RDX=BASE+name)
        expect(app[j+1],RIP=thunk(0x242)+7,RAX=thunk(op),RSP=app[j]['RSP'])
        calls=[k for k,actual in services if actual==op]
        require(len(calls)==len(returns) and calls[0]>j+1,'ungranted or repeated delay')
        for k,result in zip(calls,returns):
            expect(app[k+1],RIP=thunk(op)+7,RSP=app[k]['RSP'],RAX=result)
        if symbol in ('RegQueryValueExW','RegDeleteValueW','RegSetValueExW','RegGetValueW'):
            for k in calls:
                expect(app[k],RCX=0x5c000004)
        if symbol=='SHGetKnownFolderPath':
            expect(app[calls[0]],RCX=BASE+0x63020,RDX=0x5100,R8=0)
        if symbol=='CoTaskMemFree':
            expect(app[calls[0]],RCX=0)
        proof.append(dict(module=dll,name=symbol,slot_rva=hex(slot),calls=len(calls),
                          returned_values=[hex(v) for v in returns]))
    return proof

def verified_stop(app,pes,observed):
    require(len(app)==7951 and entry.pc_digest(app)==
            'afdd40681b50cca8fcaceafc9a47dcc9f807162c8010962980c8c75f66a69417',
            'unexpected application path or duplicate entry')
    services=entry.service_rows(app)
    signature=sha(b''.join(struct.pack('<I',op) for _,op in services))
    require(len(services)==231 and signature==
            '1a6ad667a9ab9d2c6a3bf5963b812809c9848d78aad676cd9a3516f3d35908a9' and
            not any(op in (0x32f,0x338,0x352) for _,op in services),
            'unexpected application service order or out-of-process operation')
    for j,op in services[:-1]:
        require(app[j]['RSP']%16==8,'misaligned service')
        if op not in (0x3f7,0x3f8):
            expect(app[j+1],RIP=thunk(op)+7,RSP=app[j]['RSP'])
    cfg=dispatches(app,pes)
    late=late_calls(app,pes[BASE])
    require(sum(s['RIP']==trio.CRT_RETURN for s in app)==4 and
            4+len(cfg)+len(services)==237,'incorrect transition total')
    expect(app[-2],RIP=BASE+0x8da8)
    expect(app[-1],RIP=thunk(0x3c5),RCX=0xffffffffffffffff,RDX=0x6ffff0e0,RSP=0x6fffef68)
    require(thunk(0x3c5)+7 not in observed and LAUNCHER in observed and
            DRIVER+64 not in observed and BASE+0x3ae3f not in observed,
            'unexpected return after process-query refusal')
    return dict(transitions=237,service_entries=231,service_order_sha256=signature,
                guarded_calls=cfg,late_bindings=late,blocked_service='IsWow64Process',
                blocked_op='0x3c5',crt_callbacks_returned=4)

def check_trace(raw,pes,seeded):
    require(0<len(raw)<64*1024*1024,'invalid trace length')
    if not seeded:
        return entry.check_trace(raw,pes,False)
    samples,observed,proof=read(raw,pes)
    left,calls=entry.prerequisites(samples,pes)
    first,items,cookie=entry.startup_tls(samples,observed,left)
    app=samples[first:]
    entered=entry.startup_main(app,observed,cookie)
    application=main_entry(app,pes,observed,cookie)
    stop=verified_stop(app,pes,observed)
    pcs=[row['RIP'] for row in samples]
    require(proof['normalized_pc_sha256']==
            '58abd20b71124830282605638e62f108dab5af86216ad1fd18c09ae5d7b1d10e' and
            pcs.count(ENTRY)==pcs.count(TLS[0])==pcs.count(LAUNCHER)==1 and
            pcs.count(TLS[1])==2,'missing or duplicate signed entry')
    ranges=entry.startup_bytes(observed)
    require(ranges==dict(unique_bytes=8566,rx_intervals=160,
             intervals_sha256='2b43e8a7d65df0e7c11bf1c1633cbbae68d63a2912dd2f538fc9040353c9aefa'),
            'different signed executable translations')
    for addr in trio.ENTRIES|{quad.MAIN,quad.TLS}:
        require(set(range(addr,addr+28))<=observed,'missing original dependency block')
    actual=[pc for pc in pcs if BASE<=pc<BASE+0x10a000]
    all_signed=[pc for pc in pcs if pc>=BASE]
    return dict(**proof,**stop,signed_calls=4,dependency_activations=calls,firefox_exe=True,
        executable_tls=items,entry=entered,application_main=True,application=application,
        executable_ranges=ranges,executable_block_samples=len(actual),
        executable_distinct_blocks=len(set(actual)),signed_distinct_blocks=len(set(all_signed)),
        signed_block_samples=len(all_signed),verified_rx_bytes=sum(a>=BASE for a in observed),
        entry_returned=False,browser_window=False)
