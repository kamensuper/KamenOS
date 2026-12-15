#!/usr/bin/env python3
"""Verify actual Reader frames against the ISO's text and embedded FFNT atlas.

Never uses an expected screenshot. Compare text RGB hashes, excluding only a
32x32 box around the default PS/2 cursor. Also verify the page, file, and
reload indicators; an unchanged page with a changed serial log must fail.
"""
import hashlib
import struct
from reader_fs import require

STATES = {
    'guide': ('guide.txt', 0, False),
    'notes': ('notes.txt', 0, False),
    'page2': ('notes.txt', 1, False),
    'home': ('notes.txt', 0, False),
    'reload': ('notes.txt', 0, True),
    'back': ('guide.txt', 0, False),
}
INK = (36, 50, 69)
PAPER = (248, 246, 241)
NIGHT = (17, 30, 47)
MUTED = (168, 185, 201)
ACCENTS = {'guide.txt': (240, 154, 81), 'notes.txt': (109, 210, 200)}
INACTIVE = (51, 68, 91)
BODY = (208, 259, 816, 507)
STATUS = (656, 192, 764, 212)
HIDE = (506, 378, 538, 410)
PAGE_TABS = ((208, 537, 506, 541), (518, 537, 816, 541))
BAND = (168, 157, 856, 163)


def fonts(kernel):
    """Extract widths and opacity tables for the kernel's two regular fonts."""
    magic = b'FFNT' + struct.pack('<I', 66)
    require(kernel.count(magic) == 1, 'missing or repeated KamenOS font atlas')
    start = kernel.index(magic) + 8
    found = {}
    for _ in range(66):
        require(start + 1817 <= len(kernel), 'truncated font data')
        face, bold, size, height = kernel[start:start+4]
        widths = kernel[start+8:start+369]
        offsets = struct.unpack_from('<361I', kernel, start+369)
        length = struct.unpack_from('<I', kernel, start+1813)[0]
        start += 1817
        require(0 < height < 128 and start+length <= len(kernel), 'invalid font geometry')
        if face == bold == 0 and size in (14, 16):
            glyphs = {}
            for value in range(32, 127):
                width, off = widths[value-32], offsets[value-32]
                require(0 < width < 128 and off + width * height <= length, 'invalid glyph')
                glyphs[value] = (width, kernel[start+off:start+off+width*height])
            found[size] = (height, glyphs)
        start += length
    require(set(found) == {14, 16}, 'missing regular text fonts')
    return found


def hash_rows(box, rows):
    left, top, right, bottom = box
    digest = hashlib.sha256()
    n = 0
    for i, row in enumerate(rows):
        require(len(row) == 3*(right-left), 'wrong RGB row length')
        x0, y0, x1, y1 = HIDE
        if y0 <= i + top < y1 and left <= x0 < x1 <= right:
            row = row[:3*(x0-left)] + row[3*(x1-left):]
        digest.update(row)
        n += len(row)
    require(n > 0 and i+1 == bottom-top, 'wrong RGB row count')
    return dict(pixels=n//3, sha256=digest.hexdigest())


def text_hash(lines, pitch, box, font, fg, bg):
    """Compute a row-wise digest of expected glyphs, not an image asset."""
    height, glyphs = font
    width = box[2]-box[0]
    colors = [bytes((a*f + (255-a)*b + 127)//255 for f, b in zip(fg, bg))
              for a in range(256)]

    def rows():
        for i in range(box[3]-box[1]):
            line, y = divmod(i, pitch)
            row = bytearray()
            if line < len(lines) and y < height:
                for ch in lines[line]:
                    w, alpha = glyphs[ch]
                    for a in alpha[y*w:(y+1)*w]:
                        row.extend(colors[a])
            require(len(row) <= width*3, 'line wider than expected')
            row.extend(bytes(bg)*(width-len(row)//3))
            yield bytes(row)
    return hash_rows(box, rows())


def expected(docs, kernel):
    """Compute each reference from FalsFS content, never from a captured frame."""
    atlas = fonts(kernel)
    result, bodies, headers = {}, {}, {}
    for name, (leaf, page, reload) in STATES.items():
        key = (leaf, page)
        if key not in bodies:
            rows = docs[leaf].splitlines()[page*10:page*10+10]
            bodies[key] = text_hash(rows, 24, BODY, atlas[16], INK, PAPER)
        if reload not in headers:
            status = b'Reopened' if reload else b'Read only'
            headers[reload] = text_hash([status], 20, STATUS, atlas[14], MUTED, NIGHT)
        result[name] = {**bodies[key], 'status_sha256': headers[reload]['sha256'],
                        'leaf': leaf, 'page': page+1, 'reloaded': reload}
    return result


def actual_hash(im, box):
    row_width = (box[2]-box[0])*3
    buf = im.crop(box).tobytes()
    return hash_rows(box, (buf[i:i+row_width] for i in range(0, len(buf), row_width)))


def uniform(im, box, rgb):
    rounded = im.crop(box)
    return rounded.tobytes() == bytes(rgb) * rounded.width * rounded.height


def verify(im, name, reference):
    require(im.size == (1024, 768) and im.mode == 'RGB', 'expected a 1024x768 RGB screen')
    leaf, page, reload = STATES[name]
    accent = ACCENTS[leaf]
    require(uniform(im, BAND, accent), 'unexpected Reader accent: ' + name)
    for i, box in enumerate(PAGE_TABS):
        require(uniform(im, box, accent if i == page else INACTIVE), 'wrong page tab: ' + name)
    now = {**actual_hash(im, BODY), 'status_sha256': actual_hash(im, STATUS)['sha256'],
           'leaf': leaf, 'page': page+1, 'reloaded': reload}
    require(now == reference[name], f'{name} does not match FalsFS text and status: {now}')
    return now
