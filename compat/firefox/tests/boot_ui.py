#!/usr/bin/env python3
"""Exercise the gated desktop bridge with the existing fixed USER32 lifecycle
program. No signed application instructions or browser content are claimed.
Never edit the user's kernel: build only a private source copy.
"""
import argparse
import copy
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'compat/user32'))
import lifecycle as life
from lifecycle import require


def patch(tree, raster):
    # Reuse the fixed, verified PE diagnostic and its exact import manifest.
    # Require specific anchors; do not graft this test onto other launchers.
    path = tree / 'kernel/kwin_gui_lab.c'
    source = path.read_text()
    def once(old, new):
        nonlocal source
        require(source.count(old) == 1, 'unexpected GUI code: ' + old)
        source = source.replace(old, new)
    once('#include "kwin_usage.h"', '#include "kwin_usage.h"\n#include "../compat/firefox/kwin_ff_ui.h"')
    once('    struct kwin_usage usage;', '''    struct kwin_usage usage;
    struct kwin_ff_ui ui;
    u32 approvals;''')
    once('    const u64 rva=dest-s->fixture->image_base;', '''    const u64 rva=dest-s->fixture->image_base;
    ++((struct run_gui *)ctx)->approvals;''')
    once('    if (op == KWU_COMPLETE) return kwu_complete(s->vm, r);',
         '''    if (op==KWU_PeekMessageW || op==KWU_DefWindowProcW) {
        const char *name=op==KWU_PeekMessageW?"PeekMessageW":"DefWindowProcW";
        return kwin_ff_ui_startup_import(&s->ui,"user32.dll",name,0)==kwin_invoke_address((u32)op) &&
               kwin_ff_ui_startup_call(&s->ui,&s->process,r);
    }
    if (kwin_ff_ui_op(op)) return kwin_ff_ui_call(&s->ui,&s->process,r);''')
    once('!kwu_map_callbacks(s.vm)', '''!kwin_ff_ui_prepare(&s.ui,s.vm) ||
        kwin_ff_ui_prepare(&s.ui,s.vm) ||
        kwin_ff_ui_startup_import(&s.ui,"user32.dll","PeekMessageW",0)!=kwin_invoke_address(0x107) ||
        kwin_ff_ui_startup_import(&s.ui,"user32.dll","DefWindowProcW",0)!=kwin_invoke_address(0x10a) ||
        kwin_ff_ui_startup_import(&s.ui,"user32.dll","CreateWindowExW",0) ||
        kwin_ff_ui_startup_import(&s.ui,"user32.dll","DefWindowProcW",1) ||
        kwin_ff_ui_startup_import(&s.ui,"kernel32.dll","PeekMessageW",0) ||
        kwin_ff_ui_import(&s.ui,"user32.dll","KWU_COMPLETE",0)''')
    once('        !kwin_vm_map(s.vm, KWU_SCRATCH_VA, KWIN_PE_PAGE, KWIN_VM_R | KWIN_VM_W, NULL, 0) ||\n', '')
    once('!kwu_open(s.vm)', '''kwin_ff_ui_startup_import(&s.ui,"user32.dll","PeekMessageW",0) ||
        kwin_ff_ui_bind(&s.ui,&s.process,NULL,&s) ||
        !kwin_ff_ui_bind(&s.ui,&s.process,fixture_target,&s) ||
        kwin_ff_ui_bind(&s.ui,&s.process,fixture_target,&s) ||
        !kwin_ff_ui_idle(&s.ui)''')
    once('    if (opened) kwu_close(s.vm);', '''    if (opened) {
        klog("KWU-BRIDGE: calls=%u peeks=%u default=%u returns=%u approvals=%u idle=%u",
          s.ui.calls,s.ui.peeks,s.ui.defaults,s.ui.completions,s.approvals,(u32)kwin_ff_ui_idle(&s.ui));
    }
    kwin_ff_ui_release(&s.ui);
    if (kwin_ff_ui_bound(&s.ui) || kwin_ff_ui_import(&s.ui,"user32.dll","PeekMessageW",0))
        klog("KWU-BRIDGE: release failed");''')
    path.write_text(source)
    early = tree / 'kernel/main.c'
    source = early.read_text()
    once('    wm_init();', """    {
        struct kwin_ff_ui early={0};
        kwin_vm *isolated=kwin_vm_create();
        bool rejected=isolated && !wm_initialized() && kwin_invoke_map(isolated) &&
            !kwin_ff_ui_prepare(&early,isolated) && !early.owner &&
            !kwin_ff_ui_startup_import(&early,"user32.dll","PeekMessageW",0);
        kwin_ff_ui_release(&early);
        kwin_vm_destroy(isolated);
        klog("KWU-BRIDGE: predesktop-rejected=%u",(u32)rejected);
    }
    wm_init();""")
    early.write_text('#include "../compat/firefox/kwin_ff_ui.h"\n'+source)
    parts = ['kwin_ff_ui'] + (['kwin_ff_gdi'] if raster else [])
    objects = ' '.join('build/' + x + '.o' for x in parts)
    defs = '-DKWIN_FF_GUI_ENABLED' + (' -DKWIN_FF_GDI_ENABLED' if raster else '')
    mk = tree / 'Makefile'
    with mk.open('a') as f:
        f.write('\n# Private desktop diagnostic only\n')
        f.write('build/kwin_gui_lab.o: CFLAGS += ' + defs + '\n')
        f.write(objects + ': build/%.o: compat/firefox/%.c $(wildcard compat/firefox/*.h kernel/*.h)\n')
        f.write('\t$(CC) $(CFLAGS) ' + defs + ' -Werror -c $< -o $@\n')
        f.write('OBJ += ' + objects + '\nbuild/kamenos.elf: ' + objects + '\n')


def check(out, raster):
    text = (out / 'serial.log').read_text(errors='replace')
    require(text.count('KWU-BRIDGE: predesktop-rejected=1') == 1, 'UI active before WM initialization')
    require('KWU-BRIDGE: release failed' not in text, 'UI binding survived release')
    pattern = (r'KWU-BRIDGE: calls=(\d+) peeks=(\d+) default=(\d+) returns=(\d+) '
               r'approvals=(\d+) idle=(\d+)')
    rows = [list(map(int, x)) for x in re.findall(pattern, text)]
    require(len(rows) == 4, 'expected normal, timeout, early exit, repeat')
    for i, (calls, peeks, defaults, ret, checks, idle) in enumerate(rows):
        require(bool(calls) and bool(checks), 'no actual UI guard activity')
        if i in (0, 3):
            require(peeks and defaults and ret and idle, 'missing startup calls or lifecycle returns')
        else:
            require(not idle, 'pending callback was lost')
    info = {'profile': 'Win64 USER32 lifecycle regression, not browser execution',
            'gdi_bridge': raster, 'columns': ['calls', 'peeks', 'defaults', 'returns', 'guards', 'idle'],
            'runs': rows}
    (out / 'bridge.json').write_text(json.dumps(info, indent=2) + '\n')
    print(json.dumps(info))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', required=True, type=Path)
    parser.add_argument('--cc', default='x86_64-w64-mingw32-gcc')
    parser.add_argument('--qemu', default='qemu-system-x86_64')
    parser.add_argument('--jobs', default=3, type=int)
    parser.add_argument('--both', action='store_true')
    parser.add_argument('--gdi', action='store_true', help='also test optional KWG bridge')
    parser.add_argument('--ovmf-code', type=Path)
    parser.add_argument('--ovmf-vars', type=Path)
    args = parser.parse_args()
    require(bool(args.ovmf_code) == bool(args.ovmf_vars), 'provide both OVMF files')
    require(not args.both or args.ovmf_code, 'provide both OVMF files with --both')
    require(1 <= args.jobs <= 32, 'unsupported job count')
    out = args.out.resolve()
    for name in life.SOURCE_DIRS:
        require(not out.is_relative_to(ROOT / name), 'choose an output outside source directories')
    out.mkdir(parents=True, exist_ok=False)
    with tempfile.TemporaryDirectory(prefix='kwin-ff-ui-') as name:
        tree = Path(name)
        life.sources(tree)
        arrays = ''.join(life.compile_pe(out, args.cc, m)
                         for m in ['normal', 'WAIT_IN_CREATE', 'EXIT_IN_CREATE'])
        life.gate(tree, arrays)
        patch(tree, args.gdi)
        with (out / 'make.log').open('wb') as log:
            subprocess.run(['make', '-s', '-j' + str(args.jobs), 'kwin-gui-iso'], cwd=tree,
                           stdout=log, stderr=subprocess.STDOUT, check=True)
        iso = tree / 'build/kamenos-win64-gui.iso'
        if args.both:
            bios = copy.copy(args)
            bios.ovmf_code = bios.ovmf_vars = None
            configs = [('bios', bios), ('uefi', args)]
        else:
            configs = [('uefi' if args.ovmf_code else 'bios', args)]
        for label, config in configs:
            destination = out / label
            destination.mkdir()
            life.run(iso, destination, config, out)
            check(destination, args.gdi)


if __name__ == '__main__':
    main()
