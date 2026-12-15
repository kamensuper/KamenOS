#!/usr/bin/env python3
"""Replay all 14 Finder milestone evidence folders from the ISO, serial output and PNGs.

Usage: python3 verify_finder.py kamenos-win64-finder.iso evidence
This checks consistency, not authenticity. Use boot_finder.py for fresh VMs.
For the separate document control, use finder_control.py --replay.
"""
from functools import lru_cache
import sys
import boot_finder as lab
from boot_finder import app, gui, pixels, viewer
import verify_interop as prior

base = prior.base


@lru_cache(maxsize=2)
def expected(iso, digest, control):
    gui.require(gui.digest(iso) == digest, 'wrong ISO digest')
    return lab.assets(iso, control=control)


def check_run(iso, sha, folder, entry, firmware, control=False):
    gui.require(not control or entry == 7, 'control requires isolated Finder')
    docs, records, apps, finder, reader = expected(iso, sha, control)

    def transcript(raw, menu, uefi):
        return lab.checks(raw, menu, uefi, docs)

    def measure(im, name):
        if entry in (1, 7) and name in pixels.STATES:
            return pixels.verify(im, name, finder)
        if entry == 6 and name in app.pixels.STATES:
            return app.pixels.verify(im, name, reader)
        if name == 'desktop':
            gui.require(not any(app.pixels.uniform(im, app.pixels.BAND, c)
                                for c in app.pixels.ACCENTS.values()), 'stale Reader window')
            gui.require(not app.pixels.uniform(im, (180,188,181,622), pixels.EDGE),
                        'stale Finder gutter after WM_DESTROY')
        return base.visible_state(im, name)

    report = base.verify_boot(iso, sha, folder, entry, firmware, names=lab.NAMES, apps=lab.APPS,
                              check=transcript)
    prior.kernel_only(iso, report['images'])
    gui.require(report['documents'] == records and report['document_control'] is control,
                'wrong document provenance')
    gui.require(all(report['images'][k] == v for k,v in apps.items()), 'wrong Finder or Reader bytes')
    frames = {'desktop'} | {'terminal-' + k for k in lab.TERMINALS[entry]}
    if entry in (1, 7):
        frames.update(pixels.STATES)
    elif entry == 4:
        frames.update(viewer.oracle.STATES)
    elif entry == 5:
        frames.update({'open', 'click', 'space'})
    elif entry == 6:
        frames.update(app.pixels.STATES)
    return base.verify_frames(folder, report, frames, measure)


if __name__ == '__main__':
    sys.exit(base.matrix(__doc__, lab.NAMES, check_run))
