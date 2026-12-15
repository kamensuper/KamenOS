#!/usr/bin/env python3
"""Boot M9 on offline QEMU, verify mapping lifetime, text search and all older menu choices.

Usage: python3 boot_finder.py release.iso fresh-output --entry 1 [--uefi].
1 all diagnostics + Finder, 2 normal, 3 diagnostics only, 4 Viewer, 5 Signal,
6 Reader, 7 Finder without the runtime diagnostics. All runs shut down via terminal.
"""
from pathlib import Path
import mmap
import sys
import time

HERE = Path(__file__).resolve().parent
if (HERE.parent / 'reader-test' / 'boot_interop.py').is_file():
    sys.path.insert(0, str(HERE.parent / 'reader-test'))
import boot_interop as lab
from boot_interop import app, fs, gui, process, rt, runtime, viewer
import finder_pixels as pixels

FINDER = (15872, 'fb9e4141fba672413294eab3f534d631043434323c52652ee60d1f5d936cec9a')
CONTROL = 'adedaa142881c54fb1f7bd48eecf0c1c937c6064f69d19550aa3a65803c852b1'
APPS = {**lab.APPS, 'Finder.exe': FINDER}
NAMES = {**lab.NAMES, 1: 'interop-finder', 7: 'finder-only'}
TOKENS = {**lab.TOKENS, 1: lab.INTEROP + ' kwin-finder', 7: 'kwin-probe kwin-protect kwin-finder'}
TERMINALS = {**lab.TERMINALS, 1: {'summary'}, 7: {'kwin-gui'}}
FILES = dict(open=4, closed=4, reads=4, seeks=0, bytes=2534, denied=0)
MAPS = dict(create=4, closed=4, mapped=4, unmapped=4, queries=8, bytes=2534, denied=4)


def assets(iso, control=False):
    """Authenticate both documents and embedded PE files even for the separate control."""
    docs, records, images = {}, {}, {}
    with iso.open('rb') as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as disc:
        off, size = fs.iso_file(disc, b'KAMENOS.ELF;1')
        gui.require(0 < size <= 64*1024*1024, 'invalid kernel size')
        kernel = disc[off:off+size]
        gui.require(kernel.startswith(b'\x7fELF'), 'not an ELF kernel')
        for name in ('Reader.exe', 'Finder.exe'):
            n, digest = APPS[name]
            pos = kernel.find(b'MZ')
            while 0 <= pos <= len(kernel)-n:
                if fs.sha(kernel[pos:pos+n]) == digest:
                    images[name] = dict(bytes=n, sha256=digest, offset_in_iso=off+pos)
                    break
                pos = kernel.find(b'MZ', pos+2)
            gui.require(name in images, 'missing exact reviewed ' + name)
        root = fs.RootFS(disc)
        for leaf, expected in fs.HASHES.items():
            path = '/usr/share/kwin/' + leaf
            data, record = root.lookup(path)
            if control and leaf == 'notes.txt':
                expected = CONTROL
            gui.require(record['sha256'] == expected, 'wrong document: ' + leaf)
            gui.require(data not in kernel and data.decode('ascii').encode('utf-16-le') not in kernel,
                        'document unexpectedly baked into kernel')
            docs[leaf], records[path] = data, record
    return docs, records, images, pixels.expected(docs, kernel), app.pixels.expected(docs, kernel)


def events(docs):
    mapped = [f'MAP {leaf} bytes={len(data)} fnv={fs.fnv(data)}' for leaf, data in sorted(docs.items())]
    expected = ['FINDER-OPEN', *mapped]
    for name, state in pixels.selections(docs).items():
        if name == 'remap':
            expected.extend(['FINDER-UNMAPPED', *mapped])
        expected.append(pixels.marker(state))
    return expected + ['FINDER-CLOSE', 'FINDER-UNMAPPED', 'FINDER-DESTROY', 'FINDER-QUIT']


def stat_line(title, counters):
    return 'KWIN-GUI: ' + title + ' ' + ' '.join(f'{k}={v}' for k,v in counters.items())


def checks(raw, entry, uefi, docs):
    if entry not in (1, 7):
        return lab.checks(raw, entry, uefi, docs)
    lines = [gui.TIMESTAMP.sub('', gui.OVMF.sub('', line.rstrip('\r')))
             for line in raw.decode('utf-8', 'replace').split('\n')]
    commands = [s for s in lines if s.startswith('cmdline:')]
    gui.require(commands == ['cmdline: "' + TOKENS[entry] + '"'], 'wrong Finder boot command')
    marks = [(i, s) for i, s in enumerate(lines) if 'KWIN-GUI' in s]
    desk = [i for i, s in enumerate(lines) if s.startswith('desktop: started at ')]
    gui.require(len(desk) == 1 and marks and desk[0] < marks[0][0] and
                lines.count(gui.SHUTDOWN) == 1 and marks[-1][0] < lines.index(gui.SHUTDOWN),
                'Finder launch, desktop or shutdown out of order')
    text = [s for _, s in marks]
    expected = events(docs)
    gui.require(text[:-5] == [gui.STARTED] + [gui.STDOUT + msg for msg in expected],
                'unexpected input, view checksum or lifecycle: ' + repr(text))
    exit_row = gui.EXIT.fullmatch(text[-5])
    life = viewer.LIFECYCLE.fullmatch(text[-2])
    tally = gui.COUNTS.fullmatch(text[-1])
    gui.require(exit_row and int(exit_row[1]) == 42 and exit_row[2] == '600000c9' and
                len(pixels.STEPS) < int(exit_row[3]) <= 65536, 'unclean Finder CPL3 exit')
    gui.require(text[-4:-2] == [stat_line('files', FILES), stat_line('maps', MAPS)],
                'unexpected file, section, view or protection accounting')
    gui.require(life and 1 <= int(life[1]) <= 32 and tally, 'failed callback or missing window accounting')
    counts = dict(zip(('create', 'show', 'paint', 'input', 'close', 'dispatch', 'rejected', 'dropped'),
                      map(int, tally.groups())))
    gui.require(counts['create'] == counts['show'] == counts['close'] == 1 and
                counts['paint'] >= len(pixels.STATES) and counts['input'] >= len(pixels.STEPS)-1 and
                counts['dispatch'] >= counts['paint'] + len(pixels.STEPS)-1 and
                counts['rejected'] == counts['dropped'] == 0, 'incorrect Finder lifecycle')
    if entry == 1:
        # Project only the fully checked GUI section out of the older strict suite.
        drop = {i for i, _ in marks}
        prior = [s.replace(' kwin-finder"', '"') if s.startswith('cmdline:') else s
                 for i, s in enumerate(lines) if i not in drop]
        report = lab.checks('\n'.join(prior).encode(), 3, uefi, docs)
        original = gui.inspect(raw, require_desktop=True, protect=True)
        report['m1']['serial_sha256'] = fs.sha(raw)
        gui.require(original['ok'] and report['m1'] == original, 'base check projection mismatch')
    else:
        _, m1 = runtime.raw_suite(raw, TOKENS[entry], False, uefi)
        report = dict(m1=m1)
    report.update(runtime=entry == 1, gui=True, cpl=3, exit_code=42, guest_stdout=expected,
                  counts=counts, calls=int(exit_row[3]), shutdown=True, files=FILES, maps=MAPS,
                  lifecycle=dict(depth=0, peak=int(life[1]), cancelled=0))
    return report


def navigate(boot, reference):
    seen = {}
    for name, keys, _, _ in pixels.STEPS:
        if keys:
            boot.monitor.key(*keys, hold=65)
        marker = gui.STDOUT + pixels.marker(reference[name])
        seen[marker] = seen.get(marker, 0) + 1
        boot.wait_for(marker, count=seen[marker])
        # Wait for the ordinary KamenOS live-session notification to fade.
        time.sleep(6.6 if name == 'initial' else 0.16)
        boot.shot(name, lambda im: pixels.verify(im, name, reference))
    boot.close_app()


def run(opts, report, control=False):
    gui.require(not control or opts.entry == 7, 'controls require an isolated Finder boot')
    boot = viewer.Boot(opts, report)
    try:
        docs, records, images, finder, reader = assets(boot.iso, control)
        images.update(viewer.inventory(boot.iso, opts.viewer, opts.signal))
        images.update(process.extra_inventory(boot.iso))
        images.update(rt.runtime_inventory(boot.iso))
        images.update(lab.inventory(boot.iso))
        report.update(menu_entry=opts.entry, mode=NAMES[opts.entry], images=images,
                      documents=records, document_control=control)
        boot.launch()
        boot.choose(opts.entry)
        if opts.entry in (1, 7):
            navigate(boot, finder)
        elif opts.entry == 6:
            app.navigate(boot, reader)
        elif opts.entry == 4:
            boot.viewer()
        elif opts.entry == 5:
            boot.signal()
        boot.shutdown(sorted(TERMINALS[opts.entry]))
        report['checks'] = checks(boot.serial.read_bytes(), opts.entry, opts.uefi, docs)
        report['passed'] = True
    finally:
        boot.close()


if __name__ == '__main__':
    cli = viewer.parser_for(__doc__)
    cli.add_argument('--entry', type=int, choices=tuple(NAMES), default=1)
    sys.exit(viewer.execute(cli, run))
