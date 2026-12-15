#!/usr/bin/env python3
# Renders DejaVu faces into anti-aliased 8-bit alpha glyph atlases for the KamenOS kernel.
# Glyph set: Latin-1 (32..255), Cyrillic (U+0400..U+045F) and 41 symbol/box-drawing extras.
import struct, sys
from PIL import Image, ImageDraw, ImageFont
FACES = [(0,0,"DejaVuSans.ttf"),(0,1,"DejaVuSans-Bold.ttf"),(1,0,"DejaVuSerif.ttf"),
         (1,1,"DejaVuSerif-Bold.ttf"),(2,0,"DejaVuSansMono.ttf"),(2,1,"DejaVuSansMono-Bold.ttf")]
SIZES = [10,11,12,13,14,15,16,18,20,24,32]
EXTRA = [0x2013,0x2014,0x2018,0x2019,0x201C,0x201D,0x2022,0x2026,0x2190,0x2191,0x2192,0x2193,0x25B2,0x25B6,0x25BC,0x25C0,
         0x2713,0x2715,0x2302,0x2605,0x263A,0x2500,0x2502,0x250C,0x2510,0x2514,0x2518,0x251C,0x2524,0x252C,0x2534,0x253C,
         0x2588,0x2591,0x2592,0x2593,0x20AC,0x25CF,0x25CB,0x2261,0x221A]
CPS = list(range(32,256)) + list(range(0x400,0x460)) + EXTRA
assert len(CPS) == 361                      # NGLYPH in kernel/gfx.c
out = bytearray(); n = 0
for face, bold, fn in FACES:
    for size in SIZES:
        f = ImageFont.truetype(fn, size)
        asc, desc = f.getmetrics(); h = asc+desc
        widths=[]; offs=[]; data=bytearray()
        monow = max(1, round(f.getlength("M"))) if face==2 else 0
        for c in CPS:
            ch = " " if 127 <= c < 160 else chr(c)
            w = monow or max(1, int(round(f.getlength(ch))))
            w = min(w, 255)
            img = Image.new("L",(w,h),0)
            ImageDraw.Draw(img).text((0,0), ch, font=f, fill=255)
            widths.append(w); offs.append(len(data)); data += img.tobytes()
        while len(data)%4: data.append(0)
        out += struct.pack("<8B", face, bold, size, h, asc, 0,0,0)
        out += bytes(widths) + struct.pack(f"<{len(CPS)}I", *offs) + struct.pack("<I", len(data)) + data
        n += 1
open(sys.argv[1],"wb").write(b"FFNT"+struct.pack("<I",n)+out)
print("fonts:", n, "bytes:", len(out))
