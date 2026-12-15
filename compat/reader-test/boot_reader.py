#!/usr/bin/env python3
"""Boot M7 in offline QEMU, verify file reads and compare text with FalsFS.

Menus: 1 runtime + Reader, 2 normal, 3 runtime only, 4 Viewer, 5 Signal,
6 Reader only. Repeat each entry with --uefi. Requires Pillow and TCG QEMU.
"""
from pathlib import Path
import mmap
import sys
import time

HERE = Path(__file__).resolve().parent
if (HERE.parent / 'viewer-test' / 'boot_viewer.py').is_file():
    sys.path.insert(0, str(HERE.parent / 'viewer-test'))
import verify_runtime as runtime
from verify_runtime import gui, rt, process, viewer
import reader_fs as fs
import reader_pixels as pixels

READER = (11776, 'ed51ee9b03dbb16d81b3ab756565b596714f0de49ea9c1b7b4eb4a397807b3c0')
APPS = {**runtime.APPS, 'Reader.exe': READER}
NAMES = {**runtime.NAMES, 1: 'runtime-reader', 6: 'reader-only'}
TOKENS = {**runtime.TOKENS, 1: runtime.RUNTIME + ' kwin-reader',
          6: 'kwin-probe kwin-protect kwin-reader'}
TERMINALS = {**runtime.TERMINALS, 6: {'kwin-gui'}}
FILES = dict(open=4, closed=4, reads=36, seeks=8, bytes=2538, denied=3)
STEPS = [('guide', None, 'GUIDE-1', 1), ('notes', 'click', 'NOTES-1', 1),
         ('page2', 'spc', 'NOTES-2', 1), ('home', 'home', 'NOTES-1', 2),
         ('reload', 'f5', 'RELOAD', 1), ('back', 'left', 'GUIDE-1', 2)]


def events(docs):
    def read(name):
        data = docs[name]
        return f'READ {name} bytes={len(data)} fnv={fs.fnv(data)}'
    guide, notes = read('guide.txt'), read('notes.txt')
    return ['READER-OPEN', 'READER-GUARD', guide, 'READER-GUIDE-1', notes, 'READER-NOTES-1',
            'READER-NOTES-2', 'READER-NOTES-1', notes, 'READER-RELOAD', guide, 'READER-GUIDE-1',
            'READER-CLOSE', 'READER-DESTROY', 'READER-QUIT']


def checks(raw, entry, uefi, docs):
    if entry not in (1, 6):
        return runtime.runtime_checks(raw, entry, uefi)
    lines, m1 = runtime.raw_suite(raw, TOKENS[entry], entry == 1, uefi)
    desktop = next(i for i, s in enumerate(lines) if s.startswith('desktop: started at '))
    marks = [(i, s) for i, s in enumerate(lines) if 'KWIN-GUI' in s]
    gui.require(marks and desktop < marks[0][0] and marks[-1][0] < lines.index(gui.SHUTDOWN),
                'Reader lifetime out of order')
    text = [s for _, s in marks]
    expected = events(docs)
    gui.require(text[:-4] == [gui.STARTED] + [gui.STDOUT + msg for msg in expected],
                'unexpected events or wrong documents: ' + repr(text))
    exit_row = gui.EXIT.fullmatch(text[-4])
    life = viewer.LIFECYCLE.fullmatch(text[-2])
    tally = gui.COUNTS.fullmatch(text[-1])
    gui.require(exit_row and int(exit_row[1]) == 42 and exit_row[2] == '600000c9',
                'not a clean Reader CPL3 exit')
    gui.require(text[-3] == 'KWIN-GUI: files ' + ' '.join(f'{k}={v}' for k,v in FILES.items()),
                'unexpected read/seek/close or guard counters')
    gui.require(life and 1 <= int(life[1]) <= 32 and tally, 'failed callback or missing window accounting')
    counts = dict(zip(('create', 'show', 'paint', 'input', 'close', 'dispatch', 'rejected', 'dropped'),
                      map(int, tally.groups())))
    gui.require(counts['create'] == counts['show'] == counts['close'] == 1 and
                counts['paint'] >= 6 and counts['input'] >= 5 and counts['dispatch'] >= 11 and
                counts['rejected'] == counts['dropped'] == 0, 'incorrect Reader lifecycle')
    return dict(m1=m1, runtime=entry == 1, cpl=3, exit_code=42, guest_stdout=expected,
                counts=counts, calls=int(exit_row[3]), shutdown=True, files=FILES,
                lifecycle=dict(depth=0, peak=int(life[1]), cancelled=0))


def inspect_reader(iso, control=False):
    size, digest = READER
    with iso.open('rb') as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as disc:
        off, n = fs.iso_file(disc, b'KAMENOS.ELF;1')
        end = off + n
        pos = disc.find(b'MZ', off, end)
        while pos >= 0:
            candidate = disc[pos:pos+size]
            if fs.sha(candidate) == digest:
                break
            pos = disc.find(b'MZ', pos+2, end)
        gui.require(pos >= 0, 'missing exact reviewed Reader.exe bytes')
    docs, records, kernel = fs.inspect(iso, candidate, control)
    asset = dict(bytes=size, sha256=digest, offset_in_iso=pos)
    return docs, records, asset, pixels.expected(docs, kernel)


def navigate(boot, reference):
    for name, key, marker, count in STEPS:
        if key == 'click':
            gui.tap(boot.monitor)
        elif key:
            boot.monitor.key(key, hold=65)
        boot.wait_for(gui.STDOUT + 'READER-' + marker, count=count)
        time.sleep(0.16)
        boot.shot(name, lambda im: pixels.verify(im, name, reference))
    boot.close_app()


def run(opts, report, control=False):
    boot = viewer.Boot(opts, report)
    try:
        docs, records, reader, ref = inspect_reader(boot.iso, control)
        images = viewer.inventory(boot.iso, opts.viewer, opts.signal)
        images.update(process.extra_inventory(boot.iso))
        images.update(rt.runtime_inventory(boot.iso))
        images['Reader.exe'] = reader
        report.update(menu_entry=opts.entry, mode=NAMES[opts.entry], images=images,
                      documents=records, document_control=control)
        boot.launch()
        boot.choose(opts.entry)
        if opts.entry in (1, 6):
            navigate(boot, ref)
        elif opts.entry == 4:
            boot.viewer()
        elif opts.entry == 5:
            boot.signal()
        boot.shutdown(sorted(TERMINALS[opts.entry], reverse=True))
        report['checks'] = checks(boot.serial.read_bytes(), opts.entry, opts.uefi, docs)
        report['passed'] = True
    finally:
        boot.close()


if __name__ == '__main__':
    cli = viewer.parser_for(__doc__)
    cli.add_argument('--entry', type=int, choices=tuple(NAMES), default=1)
    sys.exit(viewer.execute(cli, run))
