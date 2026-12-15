#!/usr/bin/env python3
"""Build a one-block local file challenge and recognize both framebuffer states."""
import argparse
from pathlib import Path
import re
import secrets

from archive import require

GUEST_PATH = "/usr/share/kwin/m19.html"
COLORS = ("196bda", "0bb892", "ffd35a", "df3872")
SIDE, STEP, BAND = 8, 20, 6
WIDTH = SIDE * STEP
ANCHOR = bytes.fromhex("ff00ff") * WIDTH
TOKEN = re.compile(rb'const seed="([0-9a-f]{32})";')


def document(seed):
    require(re.fullmatch("[0-9a-f]{32}", seed), "expected a 128-bit page seed")
    # Keep below reader_fs.RootFS.lookup's existing one-block limit. The marker
    # isn't drawn on about:blank or a network URL; only trusted input mutates it.
    html = """<!doctype html><meta charset=utf-8>
<meta http-equiv="Content-Security-Policy"
 content="default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'">
<title>KamenOS offline proof</title>
<style>
body{background:#102637;color:white;margin:24px;font:18px sans-serif}
#grid{display:grid;grid-template-columns:repeat(8,20px);width:160px;border-top:6px solid magenta}
i{width:20px;height:20px}
</style>
<h1>KamenOS / Local page</h1>
<p id="status">Waiting for local file</p><div id="grid" hidden></div>
<script>
const seed="@SEED@";
const palette=@PALETTE@;
const grid=document.querySelector('#grid');
let keys="";
function paint(){
  grid.textContent="";
  for(let i=0;i<64;i++){
    const s=parseInt(seed[i>>1],16);
    const k=keys.length?keys.charCodeAt((i>>1)%keys.length)-96:0;
    const c=((s^k)>>((i%2)*2))&3;
    const el=document.createElement("i");
    el.style.background="#"+palette[c];grid.append(el);
  }
  document.querySelector('#status').textContent=keys.length?
    "Local page responding: "+keys:"Offline. Ready for input.";
}
if(location.protocol==="file:" && location.pathname.endsWith("/m19.html")){
  grid.hidden=false;paint();
  document.addEventListener("keydown",e=>{
    if(e.isTrusted && !e.repeat && /^[a-o]$/.test(e.key) && keys.length<8){
      keys+=e.key;paint();
    }
  });
}
</script>
"""
    data = html.replace("@SEED@", seed).replace("@PALETTE@", repr(list(COLORS))).encode("ascii")
    require(len(data) <= 4096, "page exceeds fixture block")
    return data


def identify(data):
    match = TOKEN.search(data)
    require(match, "missing local proof token")
    seed = match[1].decode("ascii")
    require(document(seed) == data, "unexpected or stale local HTML")
    return seed


def challenge():
    return "".join(secrets.choice("abcdefghijklmno") for _ in range(8))


def cells(seed, keys=""):
    require(not keys or re.fullmatch("[a-o]{8}", keys), "bad keyboard challenge")
    for index, n in enumerate(seed):
        value = int(n, 16) ^ (ord(keys[index % len(keys)]) - 96 if keys else 0)
        for shift in (0, 2):
            yield bytes.fromhex(COLORS[(value >> shift) & 3])


def locate(rgb, width, height, seed, keys=""):
    """Match one exact, unobscured, 100%-zoom pattern; never rely on a title."""
    require(len(rgb) == width * height * 3 and 0 < width <= 8192 and 0 < height <= 4320,
            "invalid framebuffer")
    wanted = list(cells(seed, keys))
    stride = 3 * width
    hits = []
    pos = 0
    while True:
        off = rgb.find(ANCHOR, pos)
        if off < 0:
            break
        pos = off + len(ANCHOR)
        y, x = divmod(off // 3, width)
        if off % 3 or x + WIDTH > width or y + BAND + WIDTH > height:
            continue
        if not all(rgb[off + j*stride:off + j*stride + len(ANCHOR)] == ANCHOR
                   for j in range(1, BAND)):
            continue
        for i, pixel in enumerate(wanted):
            at = off + (BAND + (i // SIDE) * STEP + STEP // 2) * stride
            at += 3 * ((i % SIDE) * STEP + STEP // 2)
            if rgb[at:at+3] != pixel:
                break
        else:
            hits.append((x, y))
    return hits[0] if len(hits) == 1 else None


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="fresh private path named m19.html")
    args = parser.parse_args()
    if args.output.name != "m19.html":
        parser.error("output must be named m19.html")
    with args.output.open("xb") as out:
        out.write(document(secrets.token_hex(16)))
