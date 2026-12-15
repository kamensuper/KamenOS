"""Independently verify the KamenOS user-mode CFG control in a QEMU trace.
This is NOT evidence of a browser instruction. Keep the existing smoke, image
identity and rejection checks; no signed image may run in this control VM.
"""
import re

ENTRY = 0x60008000
CHECK = 0x60007000
DISPATCH = 0x60007020
PID = 0x60001800
IFACE = 0x46584b4f
SMOKE = 0x401000
# First exact GFID in the authenticated firefox.exe. This numerical address
# is intentionally NOT mapped in the small KamenOS control address space.
FOREIGN = 0x140001080
FILTER_EXTRA = ',0x60007000..0x60009fff,0x60001800..0x60001807'

# Bytes of the reviewed KamenOS control, read-only gate and PID provider.
# No instruction from Firefox is reproduced here.
_CODE = {
    ENTRY: ('4883ec28 488b0d05100000 b84f4b5846 ba68240000 41b857130000 '
            '41b917530000 ff15d90f0000 3d4f4b5846 7529 483b0ddb0f0000 7520 '
            '488b05da0f0000 b972610000 ff15bf0f0000 4889c3 4883c428 b802000000 cd80'),
    CHECK: '50 b810040000 cd80 58 c3',
    DISPATCH: '4989c3 b811040000 cd80',
    PID: 'b800020000 cd80 c3',
}
def _expected_bytes():
    result = {}
    for address, stream in _CODE.items():
        for word in stream.split():
            result[address] = bytes.fromhex(word)
            address += len(result[address])
    return result

def _require(ok, reason):
    if not ok:
        raise ValueError('CFG control trace: '+reason)

def _record(text):
    pairs = re.findall(r'\b(RAX|RCX|RDX|R8|R9|R11|RIP|RSP|CR3|EFER)\s*=([0-9a-f]{16})\b', text)
    regs = {k:int(v,16) for k,v in pairs}
    _require(len(pairs) == len(regs) == 10, 'missing, repeated, or malformed register')
    _require(re.search(r'^RIP=[0-9a-f]{16} .*? CPL=3 ',text,re.M) and
             re.search(r'^CS =0023 .* DPL=3 CS64 ',text,re.M) and
             re.search(r'^SS =001b .* DPL=3 DS ',text,re.M), 'not CPL3 x86-64')
    _require(regs['CR3'] and regs['CR3'] % 4096 == 0 and regs['EFER'] & 0x800,
             'unaligned, empty or NX-disabled address space')
    if regs['RIP'] != SMOKE:
        _require(re.search(r'^GS =001b 0000000050000000 .* DPL=3 DS ',text,re.M),
                 'incorrect primary TEB')
    return regs

def control_trace(raw, seeded=True):
    """Return a JSON-ready proof or raise ValueError on any discrepancy.

    Takes the original in_asm,cpu,nochain trace including the six standard
    0x401000 calibrators and the full signed-range rejection filters.
    """
    _require(isinstance(raw,bytes) and 0<len(raw)<1048576,'invalid trace length')
    text=raw.decode('ascii')
    expect = _expected_bytes()
    seen = set()
    for line in text.splitlines():
        if not line.startswith('0x'):
            continue
        match=re.match(r'^0x([0-9A-Fa-f]+):\s+((?:[0-9a-f]{2} )+)',line)
        _require(match, 'malformed instruction')
        at=int(match[1],16)
        if SMOKE <= at < SMOKE+0x1000:
            continue
        _require(seeded and at in expect and bytes.fromhex(match[2])==expect[at],
                 'unexpected translation or changed instruction')
        seen.add(at)
    samples=re.split(r'(?m)(?=^RAX=)',text)[1:]
    _require(len(samples)==text.count('RIP=') and len(samples)>=6,'malformed CPU samples')
    states=[_record(x) for x in samples]
    active=[]
    for s in states:
        if s['RIP']==SMOKE:
            _require(not active,'out-of-order smoke state')
            continue
        # If the PIT fires at a block boundary TCG can repeat that state.
        if not active or active[-1]!=s:
            active.append(s)
    _require(sum(s['RIP']==SMOKE for s in states)>=6,'missing CPU calibration')
    if not seeded:
        _require(not active and not seen,'unexpected control without trusted entropy')
        return dict(active=False,processes=0,provider_returns=0,denied=0)
    _require(seen==set(expect),'missing control instructions')
    paths=((PID, PID), (PID+1,None), (PID+8,None), (PID,0x6fffffe0), (PID,FOREIGN))
    pos=0
    for target, branch in paths:
        shape = [ENTRY,CHECK]
        if branch is not None:
            shape += [CHECK+8,ENTRY+0x27,ENTRY+0x2e,ENTRY+0x37,DISPATCH]
        if branch==PID:
            shape += [PID,PID+7,ENTRY+0x49]
        group=active[pos:pos+len(shape)]
        _require([s['RIP'] for s in group]==shape,'wrong call path or guard did not terminate')
        pos+=len(shape)
        _require(len({s['CR3'] for s in group})==1,'CR3 changed within a call')
        for s in group:
            pc=s['RIP']
            sp=0x6fffffb0
            if pc==ENTRY:
                sp+=40
                _require(not any(s[n] for n in ('RAX','RCX','RDX','R8','R9','R11')),
                         'dirty initial registers')
            else:
                _require([s[n] for n in ('RDX','R8','R9')]==[0x2468,0x1357,0x5317],
                         'clobbered integer arguments')
            if pc in (CHECK,DISPATCH,PID,PID+7):
                sp-=8
            if pc==CHECK+8:
                sp-=16
            _require(s['RSP']==sp,'wrong Win64 stack')
            if pc in (CHECK,CHECK+8,ENTRY+0x27,ENTRY+0x2e,ENTRY+0x37):
                _require(s['RAX']==(0x410 if pc==CHECK+8 else IFACE) and s['RCX']==target,
                         'check target or RAX preservation')
            if pc in (DISPATCH,PID,PID+7,ENTRY+0x49):
                _require(s['RCX']==0x6172 and s['RAX']==(branch if pc in (DISPATCH,PID) else 1001),
                         'dispatch target, arguments, or return')
            if pc in (PID,PID+7,ENTRY+0x49):
                _require(s['R11']==PID,'wrong target handoff')
    _require(pos==len(active),'extra user execution')
    return dict(active=True,processes=len(paths),provider_returns=1,denied=4,
                scope='KamenOS controls only; no signed process active',provider='GetCurrentProcessId',
                pid=1001,control_cpu_samples=pos)

if __name__=='__main__':
    from pathlib import Path
    import sys,json
    for f in sys.argv[1:]:
        print(json.dumps(control_trace(Path(f).read_bytes()),sort_keys=True))
