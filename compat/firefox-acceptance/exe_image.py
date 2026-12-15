"""Authenticated static evidence for the 157.0 Windows x64 Firefox executable.

These tests do NOT claim a thread ran. A CPU witness must separately establish
entry via the private sealed loader, not merely a translated byte or a log line.
No bytes are loaded on the host as code, patched, or included in the report.
"""
from collections import Counter
import struct
import quad_trace as quad
from trio_trace import sha
from boot_firefox import prepare,identity,require
from boot_leaf import signed_bytes

BASE=0x140000000
ENTRY=BASE+0x3aeb0
TLS=(BASE+0x34a80,BASE+0x38120)
DRIVER=0x60012000
SLOTS=DRIVER+4096

# Exact ranges from the original AMD64 exception table, not a disassembler's
# guesses or a scan for an entry signature. Last address is exclusive.
RANGES={
    'tls0':(0x34a80,0x34b9d,0x739cc,'4ad43b4fe84549f9d3a87ab75a6906ed461bbdf82badf8bb26446183cabe2b53'),
    'tls1':(0x38120,0x38186,0x72ab8,'75e31e2e6581aa770766e61e449cad5d551a1b4addf07561927fc8adcb5a4c56'),
    'entry':(0x3aeb0,0x3aec2,0x72a30,'dbb9a9ef061c5bd65028c3b5336a6703238339c17f151d5513572d90567c042e'),
    'stack_probe':(0x3abf0,0x3ac3e,0x72e60,'24ba2f8e6f97e3f8dec9771f775f11294b7da43ba09efabbb1bd3c079ac25b6e'),
    'init_cookie':(0x3aed0,0x3af8f,0x72ea8,'084482c926f976079f6e4b083d3af53930a95b0392a1b1aa5314071525331e98'),
    'crt':(0x3ad30,0x3aeaf,0x72e68,'76a1dff7b561e54ea11afd6fffee86a1619d10503e753d2c3b4016257faff723')
}

def checked_ranges(p):
    pos,size=p.descriptor(3)
    require((pos,size)==(0x76000,1011*12),'unexpected executable function table')
    functions=[p.n('3I',p.at(pos+i,12)) for i in range(0,size,12)]
    previous=0
    for start,end,unwind in functions:
        require(previous<=start<end and unwind%4==0 and
                0x63000<=unwind<0x74964,'bad executable runtime function')
        signed_bytes(p,start,end-start)
        previous=end
    result={}
    for name,(start,end,unwind,digest) in RANGES.items():
        loc=p.at(start,end-start)
        require((start,end,unwind) in functions and
                sha(signed_bytes(p,start,end-start))==digest,'bad signed function: '+name)
        result[name]=dict(first_va=hex(BASE+start),end_va_exclusive=hex(BASE+end),
                          length=end-start,file_offset=hex(loc),sha256=digest)
    return result

def staged_copy(p):
    h=p.identity
    require(h['image_base']==BASE and h['entry_rva']==ENTRY-BASE and
            h['image_bytes']==0x10a000 and h['entry_file_offset']==0x3a2b0 and
            h['sha256']==prepare.LAUNCHER_CLOSURE['firefox.exe'][1] and
            p.n('H',p.opt-20)==(0x8664,) and p.n('H',p.opt+70)==(0xc160,) and
            len(p.sections)==8,'wrong executable profile')
    header,=p.n('I',p.opt+60)
    data=bytearray(h['image_bytes'])
    data[:header]=p.data[:header]
    prior=header
    for rva,virt,n,disk,flags in p.sections:
        require(rva>=prior and rva+max(n,virt)<=len(data) and n and disk+n<=len(p.data)
                and flags&0xa0000000!=0xa0000000,'bad executable section')
        data[rva:rva+n]=p.data[disk:disk+n]
        prior=rva+max(n,virt)
    require(sha(data)=='2fbcd0b4501ccc48d8aa255cf6178ecf2d360fc26effaafb4d825778bf2081c3'
            and sha(signed_bytes(p,0x1000,0x6184f))==
            '326df7621694f704a2685c22297d4c938848912186ac4da2dc84fd028be2cf62',
            'changed loader input or executable text')
    return data

def relocations(p,data):
    # Preferred base. Validate the full DIR64 set, including the original
    # delay imports, without changing even one signed pointer.
    pos,size=p.descriptor(5)
    limit=pos+size
    prior=0
    pages={}
    sites=set()
    while pos<limit:
        page,n=p.n('II',p.at(pos,8))
        require(page not in pages and n>=8 and not n%4 and pos+n<=limit,'bad executable relocations')
        pages[page]=0
        for offset in range(8,n,2):
            token,=p.n('H',p.at(pos+offset,2))
            if not token:
                require(offset==n-2,'interior relocation padding')
                continue
            rva=page+(token&4095)
            require(token>>12==10 and rva>prior and not rva%8 and not 0x6f9d8<=rva<0x70490
                    and any(start<=rva and rva+8<=start+min(raw,virt) and not flags&0x20000000
                            for start,virt,raw,_,flags in p.sections),'wrong executable DIR64')
            ptr,=p.n('Q',p.at(rva,8))
            require(BASE<=ptr<BASE+len(data) and struct.unpack_from('<Q',data,rva)==(ptr,),
                    'external or modified executable pointer')
            pages[page]+=1
            prior=rva
            sites.add(rva)
        pos+=n
    require(pages=={0x63000:3,0x65000:68,0x66000:128,0x67000:176,0x68000:81,
                    0x6d000:11,0x75000:93,0x7a000:1},'unexpected executable relocation pages')
    return sites

def targets(p):
    require(p.descriptor(10)==(0x656e0,320),'unexpected load config')
    pos=p.at(*p.descriptor(10))
    check,dispatch,table,n,flags=p.n('QQQQI',pos+112)
    require((check,dispatch,table,n,flags)==(BASE+0x6d9b0,BASE+0x6d9c0,BASE+0x6d4ec,303,0x500)
            and p.n('Q',pos+88)==(BASE+0x75040,),'invalid executable guard configuration')
    fids=[BASE+p.n('I',p.at(table-BASE+4*i,4))[0] for i in range(n)]
    require(fids==sorted(set(fids)) and {ENTRY,*TLS}<=set(fids),'missing protected entry')
    for addr in fids:
        signed_bytes(p,addr-BASE,1)
    return fids

def ordinary(p,pes):
    pos,size=p.descriptor(1)
    start,total=p.descriptor(12)
    require((pos,size)==(0x6ed90,400) and (start,total)==(0x6f9d8,0xab8) and
            not any(p.n('5I',p.at(pos+380,20))),'bad executable ordinary directory')
    rows=[]
    cursor=start
    for i in range(19):
        names,timestamp,bound,lib,table=p.n('5I',p.at(pos+20*i,20))
        require(not timestamp and not bound and names and cursor==table,'altered ordinary descriptor')
        dll=p.name(lib).lower()
        while cursor<start+total:
            token,=p.n('Q',p.at(cursor,8))
            require(token<1<<32 and (token,)==p.n('Q',p.at(names+cursor-table,8)),
                    'prebound or unidentified ordinary slot')
            cursor+=8
            if not token:
                break
            rows.append((cursor-8,dll,p.name(token+2)))
        else:
            raise ValueError('ordinary table without terminator')
    digest=sha(''.join(f'{rva:x}:{dll}!{sym}\n' for rva,dll,sym in rows).encode('ascii'))
    require(cursor==start+total and len(rows)==len(set((d,n) for _,d,n in rows))==324 and
            [(d,n) for _,d,n in rows]==list(p.ordinary()) and
            digest=='94b183555443be3ef85585d88f28f97861d9aa2070d01aa337616633c8e11488',
            'wrong executable IAT coordinates')
    direct=Counter()
    for _,base,name,_ in quad.MODULES[:4]:
        exports=pes[base].exports()
        for _,dll,sym in rows:
            if dll==name:
                require(sym in exports,'absent direct dependency')
                direct[(name,exports[sym][0])]+=1
    require(direct=={('mozglue.dll','code'):52,('mozglue.dll','data'):1,
                     ('msvcp140.dll','code'):25,('msvcp140.dll','data'):1,
                     ('vcruntime140.dll','code'):8,('vcruntime140_1.dll','code'):1},
            'different signed executable dependencies')
    return digest

def delays(p,sites):
    expected=(('advapi32.dll',0x75270,54),('oleaut32.dll',0x75428,5),('ole32.dll',0x75458,6),
              ('userenv.dll',0x75490,1),('shell32.dll',0x754a0,2),('winmm.dll',0x754b8,1),
              ('user32.dll',0x754c8,9))
    pos,size=p.descriptor(13)
    require((pos,size)==(0x6da70,256) and not any(p.n('8I',p.at(pos+224,32))),'bad delay range')
    rows=[]
    ordinals=[327,2,6,9,8]
    for i,(dll,slot,length) in enumerate(expected):
        attrs,lib,handle,table,names,bound,unload,time=p.n('8I',p.at(pos+32*i,32))
        require(attrs==1 and p.name(lib).lower()==dll and table==slot and
                handle==0x75238+8*i and not any((bound,unload,time)) and
                not p.n('Q',p.at(handle,8))[0] and not p.n('Q',p.at(table+8*length,8))[0]
                and not p.n('Q',p.at(names+8*length,8))[0],'unexpected delay descriptor')
        for j in range(length):
            target,=p.n('Q',p.at(table+8*j,8))
            token,=p.n('Q',p.at(names+8*j,8))
            require(table+8*j in sites and (token==(1<<63)+ordinals[j] if i==1 else 0<token<1<<32),
                    'invalid delay slot or lookup')
            sym=f'#{ordinals[j]}' if i==1 else p.name(token+2)
            signed_bytes(p,target-BASE,1)
            rows.append((table+8*j,dll,sym,target))
    digest=sha(''.join(f'{rva:x}:{dll}!{sym}={target:x}\n' for rva,dll,sym,target in rows).encode('ascii'))
    require(len({t for *_,t in rows})==78 and
            digest=='4cc81eb06c3dfed67daafd9c60f57472d454640b782e2ac9d7929b2ee877d784',
            'unexpected original delay helpers')
    return digest

def signed_image(p,pes):
    data=staged_copy(p)
    sites=relocations(p,data)
    fids=targets(p)
    tls=p.n('QQQQII',p.at(*p.descriptor(9)))
    require(tls==(BASE+0x7a000,BASE+0x7a021,BASE+0x755a0,BASE+0x6da38,0,0x400000) and
            p.n('3Q',p.at(0x6da38,24))==(*TLS,0),'changed static executable TLS')
    return dict(sha256=p.identity['sha256'],preferred_unbound_sha256=sha(data),
                signed_rx_sha256=sha(signed_bytes(p,0x1000,0x6184f)),base=hex(BASE),
                tls=[hex(t) for t in TLS],tls_bytes=33,entry=hex(ENTRY),gfid_count=len(fids),
                dir64_count=len(sites),ordinary_slots=324,direct_code=86,direct_data=2,
                external_slots=236,ordinary_slots_sha256=ordinary(p,pes),delay_slots=78,
                delay_helpers_sha256=delays(p,sites),functions=checked_ranges(p))

def validate_inputs(inputs,images):
    pes,staged=quad.validate_inputs(inputs,images)
    name='firefox.exe'
    p=pes[BASE]=identity.launch_graph.ReadOnlyPE(inputs/name)
    staged['executable']=signed_image(p,pes)
    require(images[name]['startup']==identity.launch_graph.startup_facts(p),
            'executable startup image does not match')
    return pes,staged
