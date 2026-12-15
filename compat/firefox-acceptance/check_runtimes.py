#!/usr/bin/env python3
"""Replay all eight opt-in DLL diagnostic boots. The default Firefox check remains separate."""
from pathlib import Path
import argparse,json
from boot_leaf import prepare,identity,replay,require

def matrix(build,evidence,release,inputs):
    prepare.verify_signed(release)
    rows=[]
    kernels={}
    isos={}
    for mode,num in (('leaf',2),('duo',4)):
        iso=build/f'kamenos-win64-{mode}.iso'
        source=identity.inside(iso,inputs,True)
        kernels[mode]=source['kernel_sha256']
        isos[mode]=prepare.digest(iso)
        for fw in ('bios','uefi'):
            for rng in ('on','off'):
                folder=evidence/mode/f'{mode}-{fw}-{rng}'
                obj=replay(iso,folder,inputs,source,fw,rng=='on',mode=='duo')
                require(obj==json.loads((folder/'runtime.json').read_text()),'replay report differs')
                trace=obj['trace']
                result=trace['signed_calls']
                require(result==(num if rng=='on' else 0),'wrong number of DllMain calls')
                if result:
                    require(trace['cpl']==3 and trace['nx_enabled'] and
                            trace['other_staged_pe_observed'] is False,
                            'unexpected app or unprotected guest')
                rows.append(dict(mode=mode,firmware=fw,rdrand=rng,directory=str(folder.relative_to(evidence)),
                    terminal_shutdown=True,signed_dllmain=result,
                    observed_signed_blocks=trace.get('signed_block_samples',0),
                    distinct_signed_blocks=trace.get('distinct_signed_blocks',0),
                    matched_rx_bytes=trace.get('verified_rx_bytes',0),
                    rejected_mutations=len(obj['rejected']),serial_sha256=obj['serial_sha256'],
                    cpu_trace_sha256=trace['sha256']))
    require(len({x['serial_sha256'] for x in rows})==8,'reused boot serial transcript')
    require(len(set(kernels.values()))==2 and len(set(isos.values()))==2,'mixed boot modes')
    return dict(schema=1,release=source['release'],iso_sha256=isos,kernel_sha256=kernels,cases=rows,
        result='Two signed runtime DLLs initialized and detached in KamenOS. No browser.',
        firefox_running=False,firefox_exe=False,mozglue=False,xul=False,browser_window=False)

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('build',type=Path)
    parser.add_argument('evidence',type=Path)
    parser.add_argument('--release',type=Path,required=True)
    parser.add_argument('--inputs',type=Path,required=True)
    args=parser.parse_args()
    print(json.dumps(matrix(args.build,args.evidence,args.release,args.inputs),indent=2,sort_keys=True))

if __name__=='__main__':
    main()
