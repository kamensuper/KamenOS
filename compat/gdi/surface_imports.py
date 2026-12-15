#!/usr/bin/env python3
"""Read only pinned, SHA-checked Firefox PE files. No module is executed.
An export name match is not a claim that the browser calls it or can launch.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'firefox-acceptance'))
import prepare
from prepare import require
from launch_graph import ReadOnlyPE

class VerifiedImports(ReadOnlyPE):
    def __init__(self,path):
        if path.name!='xul.dll':
            super().__init__(path)
            return
        prepare.regular(path,256*1024*1024)
        self.data=path.read_bytes()
        require(hashlib.sha256(self.data).hexdigest()==prepare.XUL,'unrecognized XUL')
        self.opt=self.n('I',60)[0]+24
        section=self.opt+self.n('H',self.opt-4)[0]
        self.sections=[]
        for i in range(self.n('H',self.opt-18)[0]):
            head=section+40*i
            v,f,r,d=self.n('IIII',head+8)
            flags,=self.n('I',head+36)
            self.sections.append((f,v,r,d,flags))
    def entries(self,delay):
        rva,size=self.descriptor(13 if delay else 1)
        if not (rva or size): return
        step=32 if delay else 20
        for i in range(size//step):
            row=self.n('8I' if delay else '5I',self.at(rva+step*i,step))
            if not any(row): return
            require(not delay or row[0]==1,'expected RVA delay descriptor')
            dll=self.name(row[1 if delay else 3]).lower()
            table=row[4] if delay else row[0] or row[4]
            for j in range(4096):
                cell,=self.n('Q',self.at(table+8*j,8))
                if not cell: break
                require(cell<1<<32 or cell>>16==1<<47,'invalid PE thunk')
                yield dll, self.name(cell+2) if cell<1<<32 else f'#{cell&0xffff}'
            else:
                raise ValueError('missing lookup terminator')
        raise ValueError('missing descriptor terminator')

def inventory(inputs,xul):
    require(xul.name=='xul.dll','use the verified private xul.dll')
    prepare.verify_prepared(inputs,launcher_closure=True)
    data={'xul_sha256':prepare.XUL,'note':'Name intersection with isolated GUI runner, not Firefox execution.'}
    for path in [*(inputs/n for n in prepare.LAUNCHER_CLOSURE),xul]:
        pe=VerifiedImports(path)
        ordinary=[n for d,n in pe.entries(False) if d=='gdi32.dll']
        delay=[n for d,n in pe.entries(True) if d=='gdi32.dll']
        data[path.name]={'ordinary_gdi32':len(ordinary),'delay_gdi32':len(delay)}
        if path==xul:
            require(not ordinary and len(delay)==len(set(delay))==76,'unexpected XUL table')
            source=(HERE.parents[1]/'kernel/win_gdi.h').read_text()
            section=source.split('#define KWIN_GDI_APIS(X)',1)[1].split('#define KWIN_GDI_USER_APIS',1)[0]
            services=set(re.findall(r'X\((\w+),',section))
            data['gui_name_matches']=sorted(services.intersection(delay))
            data['gui_name_count']=len(data['gui_name_matches'])
            data['missing']=sorted(set(delay)-services)
        else:
            require(not ordinary and not delay,'unexpected first-five GDI dependency')
    return data

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('inputs',type=Path)
    parser.add_argument('xul',type=Path)
    opts=parser.parse_args()
    print(json.dumps(inventory(opts.inputs,opts.xul),sort_keys=True,indent=2))
