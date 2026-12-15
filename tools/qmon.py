#!/usr/bin/env python3
"""Drive a headless QEMU through its HMP monitor socket: qmon.py <socket> <command>...
Commands are passed to the monitor as they are, except:
  wait:<seconds>   pause
  home             move the pointer into the top left corner (do this once, with no menu open)
  to:<x>,<y>       move the pointer in a straight line to a screen position
  step:<n>         pixels per pointer step for the following to: commands (default 5). Use 1 when the guest draws slowly:
                   steps that get merged into one packet of more than 10 pixels are accelerated and the pointer overshoots
  click:<mask>     press and release pointer buttons (1 left, 2 right, 4 middle)
  type:<text>      type the text on a US keyboard, one key at a time; \n in it is Enter
  shot:<name>      screendump to build/<name>.ppm and convert it to build/<name>.png"""
import json, socket, sys, time
from pathlib import Path
from PIL import Image
def hmp(s, cmd):
    s.sendall((cmd + "\n").encode()); time.sleep(0.15)
    try: return s.recv(65536).decode(errors="replace")
    except socket.timeout: return ""
POS = "/tmp/fq.pos"; STEP = 5
KEYS = {" ": "spc", "\n": "ret", "\t": "tab", "-": "minus", "=": "equal", "[": "bracket_left", "]": "bracket_right", ";": "semicolon", "'": "apostrophe",
        "`": "grave_accent", "\\": "backslash", ",": "comma", ".": "dot", "/": "slash"}
KEYS.update({s: "shift-" + k for s, k in zip('!@#$%^&*()_+{}:"~|<>?', ["1", "2", "3", "4", "5", "6", "7", "8", "9", "0", "minus", "equal", "bracket_left", "bracket_right",
        "semicolon", "apostrophe", "grave_accent", "backslash", "comma", "dot", "slash"])})
def drain(s):
    time.sleep(0.2)
    try: s.recv(1 << 20)
    except socket.timeout: pass
s = socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); s.settimeout(0.5)
try: s.recv(65536)
except socket.timeout: pass
for c in sys.argv[2:]:
    if c.startswith("wait:"): time.sleep(float(c[5:]))
    elif c.startswith("step:"): STEP = max(1, int(c[5:]))
    elif c == "home":                              # pointer into the top left corner; resets the tracked position
        for _ in range(12): s.sendall(b"mouse_move -200 -200\n"); time.sleep(0.03)
        open(POS, "w").write("0 0"); drain(s)
    elif c.startswith("to:"):                      # to:x,y  straight from the tracked position, in small unaccelerated steps
        x, y = map(int, c[3:].split(",")); px, py = map(int, open(POS).read().split())
        while (px, py) != (x, y):
            dx, dy = max(-STEP, min(STEP, x - px)), max(-STEP, min(STEP, y - py)); px += dx; py += dy
            s.sendall(f"mouse_move {dx} {dy}\n".encode()); time.sleep(0.03)
        open(POS, "w").write(f"{px} {py}"); drain(s)
    elif c.startswith("click:"):                   # click:1 left, click:2 right, click:4 middle
        hmp(s, f"mouse_button {c[6:]}"); time.sleep(0.1); hmp(s, "mouse_button 0")
    elif c.startswith("type:"):
        for ch in c[5:].replace("\\n", "\n"):
            k = KEYS.get(ch) or (ch if ch.isdigit() or ch.islower() else "shift-" + ch.lower() if ch.isupper() else None)
            if not k: sys.exit(f"type: no key for {ch!r}")
            s.sendall(f"sendkey {k} 30\n".encode()); time.sleep(0.06)
        drain(s)
    elif c.startswith("shot:"):
        n = c[5:]; ppm = (Path(__file__).resolve().parent.parent / "build" / f"{n}.ppm")
        # QEMU changes directory when daemonized. Quote the absolute path for the monitor.
        hmp(s, "screendump " + json.dumps(str(ppm), ensure_ascii=False)); time.sleep(0.6)
        with Image.open(ppm) as im:
            im.save(ppm.with_suffix(".png")); print(f"shot {n}: {im.size}")
    else:
        out = hmp(s, c).strip().splitlines()
        if len(out) > 1 and "info" in c: print("\n".join(out[1:]))
