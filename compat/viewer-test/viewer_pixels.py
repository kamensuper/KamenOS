#!/usr/bin/env python3
"""Independent pixel oracle for the Win64 Viewer fixture, not a screenshot generator.

Source of truth: the two original 1280x720 RGB wallpapers shipped with KamenOS.
For each display state, derive the expected pixels mathematically from those
files. The VM test compares the exact RGB digest over the full image rectangle
except the small, fixed, native pointer overlay. No reference screenshot.
"""
from pathlib import Path
import argparse
import hashlib
import json

from PIL import Image

HERE = Path(__file__).resolve().parent
STOCK = HERE.parents[1] / 'rootfs' / 'usr' / 'share' / 'backgrounds'
FRAME = (1024, 768)
CURSOR = (506, 378, 538, 410)
SOURCE = {
    'canyon': '1545454259e7589a76ff940bc446a2be487f64f727731f0d40e5e98bbd7b91d3',
    'basalt': '5e62320c71ec464335bcef403451723369b645b218e939c32638fa432a8d2c89',
}
# Wallpaper, source crop in 512x288 application pixels, destination screen box.
NORMAL = (256, 245, 512, 288)
LARGE = (64, 122, 896, 504)
FULL = (0, 0, 512, 288)
STATES = {
    'canyon': ('canyon', FULL, NORMAL),
    'zoom': ('canyon', (128, 72, 256, 144), NORMAL),
    'basalt': ('basalt', FULL, NORMAL),
    'large': ('basalt', FULL, LARGE),
    'restored': ('basalt', FULL, NORMAL),
}
EXPECTED = {'canyon': {'pixels': 146432, 'sha256': 'f34de8864bedca73b72d3ab04b26a8f74d1755b03c1d7b5c6250d412ad237d9a'},
 'zoom': {'pixels': 146432, 'sha256': 'f9a5cee9dde5b7b897f911803e8dc5a1956d6e0b3c46d8510f30cd024510ef82'},
 'basalt': {'pixels': 146432, 'sha256': 'ee3efade30c4f9aeba91004b127fec820cceb63bcb0a26b775e062bf4fea1a85'},
 'large': {'pixels': 450560, 'sha256': '1d85e667e52a8f23fa3bd7149e6e6a92126eaa28440213ab39e13419c45a8a07'},
 'restored': {'pixels': 146432, 'sha256': 'ee3efade30c4f9aeba91004b127fec820cceb63bcb0a26b775e062bf4fea1a85'}}


def visible_runs(box):
    left, top, width, height = box
    xlo, ylo, xhi, yhi = CURSOR
    for y in range(top, top + height):
        if ylo <= y < yhi:
            yield y, left, xlo
            yield y, xhi, left + width
        else:
            yield y, left, left + width


def sha(rows):
    digest = hashlib.sha256()
    n = 0
    for row in rows:
        digest.update(row)
        n += len(row)
    if n % 3:
        raise ValueError('incomplete RGB pixel')
    return dict(pixels=n // 3, sha256=digest.hexdigest())


def derive(state, stock):
    name, src, dest = STATES[state]
    file = stock / (name + '.bmp')
    if hashlib.sha256(file.read_bytes()).hexdigest() != SOURCE[name]:
        raise ValueError('unexpected KamenOS wallpaper: ' + str(file))
    with Image.open(file) as im:
        if im.size != (1280, 720) or im.mode != 'RGB':
            raise ValueError('unexpected stock image format')
        rgb = im.load()
        sx, sy, sw, sh = src
        dx, dy, dw, dh = dest
        # Apply the two integer sample maps independently in X and Y.
        columns = [(sx + i * sw // dw) * 1280 // 512 for i in range(dw)]

        def expected_rows():
            for y, start, end in visible_runs(dest):
                row = (sy + (y - dy) * sh // dh) * 720 // 288
                colors = bytearray()
                for x in range(start, end):
                    colors.extend(rgb[columns[x - dx], row])
                yield colors
        return sha(expected_rows())


def measure(image, state):
    if image.size != FRAME:
        raise ValueError('expected a 1024x768 lab screen')
    buf = memoryview(image.convert('RGB').tobytes())
    return sha(buf[(y * FRAME[0] + a) * 3:(y * FRAME[0] + b) * 3]
               for y, a, b in visible_runs(STATES[state][2]))


def verify(image, state):
    actual = measure(image, state)
    if EXPECTED[state] != actual:
        raise ValueError(f'{state}: unexpected image pixels: {actual!r}')
    return actual


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--stock', type=Path, default=STOCK)
    parser.add_argument('--evidence', type=Path, help='recheck captured screen PNGs instead')
    opts = parser.parse_args()
    if opts.evidence:
        actual = {}
        for state in STATES:
            with Image.open(opts.evidence / (state + '.png')) as frame:
                actual[state] = verify(frame, state)
    else:
        actual = {state: derive(state, opts.stock) for state in STATES}
    print(json.dumps(actual, indent=2))
    if actual != EXPECTED:
        raise SystemExit('reference mismatch')


if __name__ == '__main__':
    main()
