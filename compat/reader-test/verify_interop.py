#!/usr/bin/env python3
"""Replay all twelve M8 interop evidence directories offline.

python3 verify_interop.py kamenos-win64-interop.iso evidence
This checks consistency, not authenticity. Use boot_interop.py for a new VM.
"""
import mmap
import sys
import boot_interop as lab
from boot_interop import gui, app, fs, viewer
import verify_reader as prior

base = prior.base


def kernel_only(iso, images):
    """Prove every manifest offset falls within /boot/kamenos.elf."""
    with iso.open('rb') as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as disc:
        off, size = fs.iso_file(disc, b'KAMENOS.ELF;1')
        positions = sorted((meta['offset_in_iso'], meta['bytes']) for meta in images.values())
        previous = off
        for pos, n in positions:
            gui.require(previous <= pos and pos + n <= off + size,
                        'overlapping images or payload outside kernel')
            previous = pos+n


def check_run(iso, sha, folder, entry, firmware):
    docs, records, reader, ref = prior.expected(iso, sha, False)

    def transcript(raw, menu, uefi):
        return lab.checks(raw, menu, uefi, docs)

    def measure(im, name):
        if name in app.pixels.STATES:
            return app.pixels.verify(im, name, ref)
        if name == 'desktop':
            gui.require(not any(app.pixels.uniform(im, app.pixels.BAND, c)
                                for c in app.pixels.ACCENTS.values()), 'stale Reader window')
        return base.visible_state(im, name)

    report = base.verify_boot(iso, sha, folder, entry, firmware, names=lab.NAMES, apps=lab.APPS,
                              check=transcript)
    kernel_only(iso, report['images'])
    gui.require(report['documents'] == records and report['images']['Reader.exe'] == reader and
                report['document_control'] is False, 'document or Reader mismatch')
    frames = {'desktop'} | {'terminal-' + k for k in lab.TERMINALS[entry]}
    if entry in (1, 6):
        frames.update(app.pixels.STATES)
    elif entry == 4:
        frames.update(viewer.oracle.STATES)
    elif entry == 5:
        frames.update({'open', 'click', 'space'})
    return base.verify_frames(folder, report, frames, measure)


if __name__ == '__main__':
    sys.exit(base.matrix(__doc__, lab.NAMES, check_run))
