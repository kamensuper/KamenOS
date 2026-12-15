#!/usr/bin/env python3
"""Reproduce the exact blocked application-main probe; see boot_exe for flags.
No operational browser or page is claimed, even for an accepted positive run.
"""
import json
from boot_exe import capture,options,FILTER
from boot_firefox import require
from application_log import replay

def main():
    opts=options()
    source=capture(opts)
    if opts.capture_only:
        print('Captured diagnostic only; not verified and not a browser launch.')
        return
    manifest=opts.out/'application.json'
    proof=replay(opts.iso,opts.out,opts.inputs,source,'uefi' if opts.uefi else 'bios',opts.rdrand,FILTER)
    if opts.replay:
        require(proof==json.loads(manifest.read_text()),'replay report differs')
    else:
        with manifest.open('x') as out:
            out.write(json.dumps(proof,indent=2,sort_keys=True)+'\n')
    print(f"{proof['firmware']}: {proof['stage']}; {len(proof['rejected'])} negative controls rejected. "
          "Not a browser session.")

if __name__=='__main__':
    main()
