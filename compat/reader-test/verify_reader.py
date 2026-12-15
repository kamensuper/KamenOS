#!/usr/bin/env python3
"""Replay the Reader lab's twelve menu/firmware evidence directories offline.

python3 verify_reader.py kamenos-win64-reader.iso evidence
Checks consistency, not origin of screenshots. Boot with boot_reader.py to
reproduce; reader_control.py also tests an isolated one-byte document change.
"""
from functools import lru_cache
import sys
import boot_reader as app
from boot_reader import gui, runtime, pixels, viewer

base = runtime.base


@lru_cache(maxsize=2)
def expected(iso, digest, control):
    gui.require(gui.digest(iso) == digest, 'wrong ISO digest')
    return app.inspect_reader(iso, control=control)


def check_run(iso, sha, folder, entry, firmware, control=False):
    docs, records, reader, ref = expected(iso, sha, control)

    def transcript(raw, menu, uefi):
        return app.checks(raw, menu, uefi, docs)

    def measure(im, name):
        if name in pixels.STATES:
            return pixels.verify(im, name, ref)
        if name == 'desktop':
            gui.require(not any(pixels.uniform(im, pixels.BAND, c)
                                for c in pixels.ACCENTS.values()), 'stale Reader window')
        return base.visible_state(im, name)

    report = base.verify_boot(iso, sha, folder, entry, firmware, names=app.NAMES, apps=app.APPS,
                              check=transcript)
    gui.require(report['documents'] == records and report['images']['Reader.exe'] == reader and
                report['document_control'] is control, 'document or Reader mismatch')
    frames = {'desktop'} | {'terminal-' + k for k in app.TERMINALS[entry]}
    if entry in (1, 6):
        frames.update(pixels.STATES)
    elif entry == 4:
        frames.update(viewer.oracle.STATES)
    elif entry == 5:
        frames.update({'open', 'click', 'space'})
    return base.verify_frames(folder, report, frames, measure)


if __name__ == '__main__':
    sys.exit(base.matrix(__doc__, app.NAMES, check_run))
