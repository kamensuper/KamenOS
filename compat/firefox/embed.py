#!/usr/bin/env python3
"""Build a non-executable .rodata snapshot after rechecking signed provenance.
No Mozilla content is distributed. The five readonly inputs are caller-supplied."""
from pathlib import Path
import subprocess, sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'firefox-acceptance'))
import prepare

def main(release,inputs,target):
    prepare.verify_signed(release)
    record=prepare.verify_prepared(inputs,launcher_closure=True)
    target.mkdir(mode=0o700,parents=True,exist_ok=True)
    obj=target/'signed.o.tmp'
    public=target/'signed.o'
    asm=['.section .rodata.kwin_browser,"a",@progbits']
    # Out-of-process WER directory entry, never another image or loader.
    wer=record['core_files']['mozwer.dll']
    if wer!='dbe68aa13daad472f29462bb69f32970aebe5713bb8304b74c5b6e2634a3f3c1':
        raise ValueError('incorrect WER directory identity')
    asm.extend(['.balign 16','.asciz "KWIN-FF-WER"','.global kwin_ff_wer_identity',
                'kwin_ff_wer_identity:', '.byte '+','.join(map(str,bytes.fromhex(wer)))])
    for index,name in enumerate(prepare.LAUNCHER_CLOSURE):
        payload=(inputs/name).read_bytes()
        meta=prepare.describe(name,payload)
        if record['images'][name]!=meta: raise ValueError('input changed: '+name)
        # Snapshot exact bytes once, at fixed private filenames. Rechecking
        # inside the guest protects the true input even across build changes.
        f=target/('original'+str(index)+'.bin')
        f.write_bytes(payload)
        symbol='kwin_ff_original_'+str(index)
        asm.extend(['.balign 4096','.global '+symbol,symbol+':','.incbin "'+f.name+'"',
                    '.global '+symbol+'_end',symbol+'_end:'])
    asm.append('.section .note.GNU-stack,"",@progbits')
    subprocess.run(['cc','-x','assembler','-c','-o',obj.name,'-'],input='\n'.join(asm)+'\n',
                   text=True,check=True,cwd=target,timeout=60)
    obj.replace(public)
    print('KWIN-FF verified: '+record['release']+', SHA-512 + signed checksums, core files='+str(len(record['core_files'])))
if __name__=='__main__':
    if len(sys.argv)!=4 or not all(sys.argv[1:]): sys.exit('usage: embed.py RELEASE INPUTS TARGET')
    main(*(Path(x).absolute() for x in sys.argv[1:]))
