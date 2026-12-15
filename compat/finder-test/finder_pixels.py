#!/usr/bin/env python3
"""Independent Finder oracle, from ISO documents and two FFNT coverage tables.

Every client-area pixel outside the 32x32 PS/2 cursor box is checked. There is
no reference PNG. Expected rows are hashed; never touch a captured screenshot.
The supplied sequence covers a miss, cross-file selection, forward/back,
wraparound, clear, and full remapping. Nothing here assumes a hit count.
"""
from functools import lru_cache
import struct
import reader_pixels as rp
from reader_fs import require

# (capture, QEMU qcodes, complete requested text, movement through matches)
STEPS = [
    ('initial', (), '', 0),
    ('s', ('s',), 's', 0),
    ('sk', ('k',), 'sk', 0),
    ('sky', ('y',), 'sky', 0),
    ('back', ('backspace',), 'sk', 0),
    ('skz', ('z',), 'skz', 0),
    ('restore', ('backspace',), 'sk', 0),
    ('next', ('ret',), 'sk', 1),
    ('previous', ('shift', 'ret'), 'sk', -1),
    ('last', ('up',), 'sk', -1),
    ('first', ('down',), 'sk', 1),
    ('clear', ('esc',), '', 0),
    ('remap', ('f5',), '', 0),
]
STATES = {s[0] for s in STEPS}
WIDTH = 744
BANDS = {'toolbar': (140, 149, 884, 188), 'document': (140, 188, 884, 622),
         'status': (140, 622, 884, 645)}
# Granite, the default root image's system palette.
ACCENT, FACE, FG, PAPER, INK, EDGE, WHITE = (
    bytes.fromhex(c) for c in ('a8554a', 'e6e3df', '242120', 'faf9f7', '1c1a19', '4a4642', 'ffffff'))


def mix(a, b, weight):
    return bytes((x*(100-weight) + y*weight)//100 for x, y in zip(a, b))


MUTED = mix(FACE, FG, 70)
ACTIVE = mix(PAPER, ACCENT, 7)


def selections(docs):
    """Case-insensitive line matches, ordered by filename and 1-based line."""
    lines = [(leaf, i, row.lower()) for leaf in sorted(docs)
             for i, row in enumerate(docs[leaf].splitlines(), 1) if row]
    doc, line, index = 'guide.txt', 1, 0
    result = {}
    for name, keys, query, move in STEPS:
        hits = [(f, i) for f, i, row in lines if query.encode('ascii') in row]
        if hits:
            index = (index+move) % len(hits) if move else 0
            doc, line = hits[index]
        # An empty result leaves the previous document visible, no selection.
        result[name] = dict(query=query, leaf=doc, line=line, row=index+1 if hits else 0, hits=len(hits))
    return result


def marker(state):
    return f'FIND chars={len(state["query"])} hits={state["hits"]} row={state["row"]}'


def atlas(kernel):
    magic = b'FFNT'+struct.pack('<I', 66)
    require(kernel.count(magic) == 1, 'missing or repeated KamenOS font atlas')
    start = kernel.index(magic)+8
    found = {}
    needed = {(0, 0, 13): 'ui', (2, 0, 14): 'body'}
    for _ in range(66):
        require(start+1817 <= len(kernel), 'truncated font')
        name = needed.get(tuple(kernel[start:start+3]))
        h = kernel[start+3]
        length = struct.unpack_from('<I', kernel, start+1813)[0]
        end = start+1817+length
        require(end <= len(kernel), 'truncated pixel table')
        if name is not None:
            require(h == 17 and name not in found, 'unsupported font')
            glyphs = {}
            for i in range(95):
                w = kernel[start+8+i]
                offset = struct.unpack_from('<I', kernel, start+369+i*4)[0]
                require(0 < w < 32 and (name == 'ui' or w == 8) and offset+w*h <= length,
                        'bad glyph extent or metric')
                p = start+1817+offset
                glyphs[chr(32+i)] = (w, tuple((x, y, a) for y in range(h) for x in range(w)
                                               if (a := kernel[p+x+w*y])))
            found[name] = glyphs
        start = end
    require(set(found) == {'ui', 'body'}, 'missing Finder fonts')
    return found


@lru_cache(maxsize=16384)
def blend(bg, fg, a):
    return bytes((x*(255-a)+y*a+127)//255 for x, y in zip(bg, fg))


def width(font, text):
    return sum(font[ch][0] for ch in text)


class Band:
    """A bounded set of expected scanlines for the current numerical digest."""
    def __init__(self, name):
        self.box = BANDS[name]
        self.top = self.box[1]-149
        self.rows = [bytearray(FACE*WIDTH) for _ in range(self.box[3]-self.box[1])]

    def fill(self, x, y, end, stop, color):
        require(0 <= x <= end <= WIDTH and self.top <= y <= stop <= self.top+len(self.rows),
                'invalid reference rectangle')
        run = color*(end-x)
        for row in self.rows[y-self.top:stop-self.top]:
            row[3*x:3*end] = run

    def text(self, font, x, y, text, color, right=False):
        if right:
            x -= width(font, text)
        for ch in text:
            w, coverage = font[ch]
            require(0 <= x <= WIDTH-w and self.top <= y <= self.top+len(self.rows)-17,
                    'text outside reference band')
            for dx, dy, a in coverage:
                row, off = self.rows[y+dy-self.top], 3*(x+dx)
                row[off:off+3] = blend(bytes(row[off:off+3]), color, a)
            x += w
        return x

    def digest(self):
        return rp.hash_rows(self.box, self.rows)


def toolbar(ui, query, enabled):
    b = Band('toolbar')
    b.fill(0, 38, WIDTH, 39, EDGE)
    b.text(ui, 11, 12, 'Find:', FG)
    b.fill(49, 7, 552, 32, ACCENT)
    b.fill(50, 8, 551, 31, PAPER)
    caret = b.text(ui, 55, 12, query, INK)
    b.fill(caret, 12, caret+1, 28, INK)
    for left, end, caption in ((561, 650, 'Previous'), (656, 735, 'Next')):
        b.fill(left, 7, end, 32, EDGE)
        b.fill(left+1, 8, end-1, 31, WHITE)
        b.fill(left+2, 9, end-1, 31, FACE)
        x = (left+end-width(ui, caption))//2
        b.text(ui, x, 12, caption, FG if enabled else MUTED)
    return b.digest()


def status(ui, state):
    b = Band('status')
    b.fill(0, 473, WIDTH, 474, EDGE)
    b.fill(118, 477, 119, 492, EDGE)
    b.text(ui, 10, 477, state['leaf'], FG)
    b.text(ui, 130, 477, 'Line '+str(state['line']), FG)
    count, row = state['hits'], state['row']
    if not count:
        message = 'No matches   |   2 files searched'
    elif not state['query']:
        message = '2 files'
    elif count == 1:
        message = '1 match   |   2 files searched'
    else:
        message = f'Match {row} of {count}   |   2 files searched'
    b.text(ui, 733, 477, message, FG, right=True)
    return b.digest()


def document(mono, data, state):
    b = Band('document')
    b.fill(40, 39, 41, 473, EDGE)
    b.fill(41, 39, WIDTH, 473, PAPER)
    query = state['query']
    for i, line in enumerate(data.decode('ascii').splitlines(), 1):
        y = 46 + 21*(i-1)
        active = state['hits'] and state['line'] == i
        b.text(mono, 32, y, str(i), INK if active else MUTED, right=True)
        if active:
            b.fill(41, y-2, WIDTH, y+19, ACTIVE)
        if query and query in line.lower():
            x = 52+8*line.lower().index(query)
            end = x+8*len(query)
            b.fill(x, y-1, end, y+17, mix(PAPER, ACCENT, 29 if active else 15))
            if active:
                b.fill(x, y+16, end, y+17, ACCENT)
        b.text(mono, 52, y, line, INK)
    return b.digest()


def expected(docs, kernel):
    fonts = atlas(kernel)
    states = selections(docs)
    cached, refs = {}, {}
    for name, state in states.items():
        key = tuple(state.values())
        if key not in cached:
            parts = dict(toolbar=toolbar(fonts['ui'], state['query'], bool(state['hits'])),
                         document=document(fonts['body'], docs[state['leaf']], state),
                         status=status(fonts['ui'], state))
            cached[key] = dict(**state, bands=parts, pixels=sum(row['pixels'] for row in parts.values()))
        refs[name] = cached[key]
    return refs


def verify(im, name, reference):
    require(im.size == (1024, 768) and im.mode == 'RGB', 'expected a 1024x768 RGB screen')
    expected_state = reference[name]
    observed = {band: rp.actual_hash(im, rect) for band, rect in BANDS.items()}
    failed = [band for band in BANDS if observed[band] != expected_state['bands'][band]]
    require(not failed, f'{name}: incorrect visible Finder bands: {failed}; observed={observed}')
    return dict(**{k: v for k, v in expected_state.items() if k != 'bands'}, bands=observed)
