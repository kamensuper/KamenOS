"""Positive-only Firefox 157 CPL3 checks; filtering/tracing is local to this QEMU child."""
import re
import struct
from archive import require, sha

EXE = 0x140000000
START, CALLEE = EXE + 0x3AEB0, EXE + 0x3AED0
CALL, MAIN, ENV_RETURN = EXE + 0x3AE32, EXE + 0x20E40, EXE + 0x20E8B
DLL, INIT = 0x2D67DD0, 0x2D685C0
XRE = 0x1970E70
GATE, SCRATCH = 0x60FFD000, 0x60FFE000
CREATE, BEGIN, END = 0x60001018, 0x60001080, 0x60001088
SMOKE = 0x401000
XUL_DIGEST = "f03eff796427769e02711488eae56fb7fd45a82f408ac84ef013ff79f9f19a17"
INSTRUCTION = re.compile(r"^0x([0-9a-fA-F]+):\s+((?:[0-9a-f]{2}(?: |$))+)")


class Profile:
    """Derive admissible translations only from the pinned offline images."""
    def __init__(self, exe, xul, base, wnd=None):
        from boot_leaf import signed_bytes
        from application_trace import signed_application
        from launch_graph import ReadOnlyPE
        from prepare import regular

        signed_application(exe)
        regular(xul, 177537664)
        self.data = xul.read_bytes()
        require(sha(self.data) == XUL_DIGEST, "wrong xul.dll")
        # ReadOnlyPE.__init__ intentionally accepts just the five launcher
        # files. Use its bounded section readers on the separately pinned XUL.
        self.opt = struct.unpack_from("<I", self.data, 60)[0] + 24
        section = self.opt + struct.unpack_from("<H", self.data, self.opt-4)[0]
        self.sections = []
        for i in range(struct.unpack_from("<H", self.data, self.opt-18)[0]):
            off = section + 40*i
            virt, start, raw, disk = struct.unpack_from("<4I", self.data, off+8)
            flags, = struct.unpack_from("<I", self.data, off+36)
            self.sections.append((start, virt, raw, disk, flags))
        self.at = lambda rva, n: ReadOnlyPE.at(self, rva, n)
        require(struct.unpack_from("<I", self.data, self.opt+16)[0] == DLL,
                "wrong XUL entry")
        # Resolve the named bootstrap export independently, before the VM.
        directory, = struct.unpack_from("<I", self.data, self.opt+112)
        exports = self.at(directory, 40)
        count, functions, names, ordinals = struct.unpack_from("<4I", self.data, exports+24)
        targets = []
        for i in range(count):
            rva, = struct.unpack_from("<I", self.data, self.at(names + i*4, 4))
            if self.data.startswith(b"XRE_GetBootstrap\0", self.at(rva, 17)):
                idx, = struct.unpack_from("<H", self.data, self.at(ordinals + i*2, 2))
                targets.append(struct.unpack_from("<I", self.data, self.at(functions + idx*4, 4))[0])
        require(targets == [XRE], "wrong XRE_GetBootstrap export")
        size = struct.unpack_from("<I", self.data, self.opt+56)[0]
        require(base % 65536 == 0 and base >= 0x100000000 and base+size < 1 << 47 and
                (base+size <= EXE or base >= EXE + 0x10A000) and
                (base+size <= 0x180000000 or base >= 0x18300C000),
                "invalid XUL base or overlap with launcher closure")
        self.base = base
        self.proc = None
        if wnd is not None:
            va, n = struct.unpack_from("<2I", self.data, self.opt+112+8*3)
            off = self.at(va, n)
            require(n % 12 == 0 and any(start == wnd for start, _, _ in
                    struct.iter_unpack("<3I", memoryview(self.data)[off:off+n])),
                    "WndProc not a signed XUL runtime function")
            signed_bytes(self, wnd, 1)
            self.proc = base + wnd
        self.sites = {START: 9, CALLEE: 1, CALL: 13, MAIN: 75, ENV_RETURN: 1,
                      base+DLL: 28, base+DLL+28: 5, base+INIT: 1,
                      base+XRE: 19, base+XRE+19: 1}
        self.support = {}
        if self.proc:
            require(self.proc not in self.sites, "WndProc overlaps startup sites")
            self.sites[self.proc] = 1
            self.support[GATE] = bytes.fromhex("4889c1 b87f010000 cd80")
            for va, op in ((CREATE, 0x103), (BEGIN, 0x110), (END, 0x111)):
                self.support[va] = b"\xb8"+struct.pack("<I", op)+b"\xcd\x80"
                self.support[va+7] = b"\xc3"
        self.filter = ",".join(f"{p:#x}..{p:#x}" for p in sorted(
            {*self.sites, *self.support, SMOKE}))
        self.exe = exe

    def verify(self, at, body):
        from boot_leaf import signed_bytes
        if at == SMOKE:
            return
        if at in self.support:
            require(body == self.support[at], "different KamenOS user gate")
            return
        require(at in self.sites and len(body) >= self.sites[at], "truncated or unexpected block")
        pe, va = (self.exe, EXE) if EXE <= at < EXE+0x10A000 else (self, self.base)
        require(signed_bytes(pe, at-va, len(body)) == body, "changed signed RX bytes")


def frames(raw, profile, decode, partial=False):
    """Bind the CPU sample to a *prior*, complete, byte-checked translation."""
    translated, result = set(), []
    state = body = None
    samples = 0
    for line in raw.decode("ascii").splitlines(keepends=True):
        if partial and not line.endswith("\n"):
            break
        line = line.rstrip("\r\n")
        if line.startswith("IN:"):
            require(state is None and body is None, "unfinished translation")
            body = bytearray()
        elif line.startswith("0x"):
            m = INSTRUCTION.match(line)
            require(m and body is not None, "unexpected instruction record")
            pos, chunk = int(m[1], 16), bytes.fromhex(m[2])
            if not body:
                begin = pos
            require(1 <= len(chunk) <= 8 and pos == begin + len(body), "noncontiguous TB")
            body.extend(chunk)
        elif line.startswith("RAX="):
            require(state is None, "unclosed CPU record")
            if body is not None:
                require(body, "empty translation")
                profile.verify(begin, body)
                translated.add(begin)
                body = None
            state = [line]
        elif state is not None:
            state.append(line)
            if line.startswith("EFER="):
                row = decode("\n".join(state))
                require(row["RIP"] in translated, "CPU state not tied to original bytes")
                if row["RIP"] == SMOKE:
                    require(not result, "late smoke control")
                    samples += 1
                else:
                    require(samples >= 6, "missing CPL3 smoke calibration")
                    if not result or row != result[-1]:
                        result.append(row)
                state = None
    if not partial:
        require(state is None and body is None and samples >= 6, "truncated or uncalibrated trace")
    require(len({s["CR3"] for s in result}) <= 1, "wrong address space")
    return result


def _paint(rows, i, hwnd, proc):
    """Match both real paint service returns, not just posted messages."""
    surface = None
    for j in range(i+1, len(rows)-1):
        call, post = rows[j:j+2]
        pc = call["RIP"]
        if pc == proc and call["RCX"] == hwnd and call["RDX"] in (2, 15, 0x82):
            return None
        if pc not in (BEGIN, END) or call["RCX"] != hwnd:
            continue
        if not (post["RIP"] == pc+7 and call["RSP"] == post["RSP"] and call["RDX"]):
            return None
        if pc == BEGIN:
            if surface or not post["RAX"]:
                return None
            surface = call["RDX"]
        elif call["RDX"] == surface and post["RAX"] == 1:
            return j+1
        else:
            return None
    return None


def window(rows, proc):
    """One native window. Only synchronous callbacks return to KWU_GATE_VA.
    DispatchMessageW tail-calls the WndProc. Paint proof uses thunks instead.
    """
    wins = {}
    pending = {}
    create = {}
    for i, row in enumerate(rows):
        pc, sp, h = row["RIP"], row["RSP"], row["RCX"]
        if pc == CREATE:
            create[sp] = i
        elif pc == GATE and sp-8 in pending:
            hwnd, msg = pending.pop(sp-8)
            win = wins[hwnd]
            if msg == 0x81:
                win["accepted"] = bool(row["RAX"])
            elif msg == 1:
                win["created"] = row["RAX"] & 0xFFFFFFFF != 0xFFFFFFFF
            elif msg == 2:
                win["destroy"] = True
            elif msg == 0x82 and win.get("destroy"):
                win["closed"] = i
        elif pc == CREATE+7:
            win = wins.get(row["RAX"])
            if win and win.get("created") and win["stack"]+48 == sp and sp in create:
                win["native"] = True
            create.pop(sp, None)
        elif pc == proc and 0x21000000 < h < 0x22000000 and sp % 16 == 8:
            msg, wp, lp = row["RDX"], row["R8"], row["R9"]
            if msg == 0x81 and sp+48 in create and SCRATCH <= lp < SCRATCH+4096 and not lp % 512:
                require(h not in wins, "repeated WM_NCCREATE")
                wins[h] = dict(stack=sp, scratch=lp, keys=[], paints=[])
                pending[sp] = (h, msg)
                continue
            win = wins.get(h)
            if not win or "closed" in win:
                continue
            if msg == 1 and win.get("accepted") and lp == win["scratch"] and sp == win["stack"]:
                pending[sp] = (h, msg)
            elif win.get("native"):
                if msg == 24:
                    win["shown"] = wp == 1
                elif msg == 5:
                    win["size"] = wp != 1 and lp & 65535 >= 160 and (lp >> 16) & 65535 >= 166
                elif msg == 15 and win.get("shown") and win.get("size"):
                    end = _paint(rows, i, h, proc)
                    if end is not None and (not win["paints"] or win["paints"][-1] < i):
                        win["paints"].append(end)
                elif msg == 0x100 and 65 <= wp <= 79:
                    win["keys"].append((i, chr(wp + 32)))
                elif msg in (2, 0x82):
                    pending[sp] = (h, msg)
            if win.get("shown") and win.get("size") and win["paints"]:
                win["qualified"] = True
    candidates = [(h, w) for h, w in wins.items() if w.get("qualified")]
    require(len(candidates) <= 1, "ambiguous native browser window")
    return candidates[0] if candidates else (None, None)


def evidence(rows, profile):
    """Keep distinct entry, post-execution, XRE and window milestones."""
    report = dict(firefox_exe=False, launcher_main=False, xul_mapped=None, xul_executed=False,
                  xre_get_bootstrap=False, firefox_window=False, window_closed=False,
                  window_visible=False)
    pcs = [r["RIP"] for r in rows]

    def match(sequence, after=0):
        for i in range(after, len(rows)-len(sequence)+1):
            if pcs[i:i+len(sequence)] == sequence:
                return i
        return None

    i = match([START, CALLEE])
    if i is None:
        return report, None, None
    require(rows[i]["RSP"] == rows[i+1]["RSP"]+48, "wrong signed EXE stack change")
    report["firefox_exe"] = True
    i = match([CALL, MAIN, ENV_RETURN], i+2)
    if i is None:
        return report, None, None
    caller, main, post = rows[i:i+3]
    require(caller["RSP"] == main["RSP"]+8 and main["RSP"] == post["RSP"]+0xBD8 and
            1 <= main["RCX"] <= 128 and main["RDX"] and main["R8"], "wrong application main")
    report["launcher_main"] = True
    entry, bootstrap = profile.base+DLL, profile.base+XRE
    i = match([entry], i+3)
    if i is None:
        return report, None, None
    # A before-state at matching signed bytes establishes a code mapping,
    # NOT execution. Require both the conditional result and the nested call.
    first = rows[i]
    require(first["RCX"] == profile.base and first["RDX"] == 1 and first["RSP"] % 16 == 8,
            "wrong XUL PROCESS_ATTACH")
    report["xul_mapped"] = True
    if pcs[i:i+3] != [entry, entry+28, profile.base+INIT]:
        return report, None, None
    require(first["RSP"] == rows[i+1]["RSP"]+40 == rows[i+2]["RSP"]+48,
            "wrong signed XUL post-state")
    report["xul_executed"] = True
    i = match([bootstrap, bootstrap+19], i+3)
    if i is None:
        return report, None, None
    require(rows[i]["RCX"] and rows[i]["RSP"] == rows[i+1]["RSP"]+56, "bad XRE post-state")
    report["xre_get_bootstrap"] = True
    if not profile.proc:
        return report, None, None
    h, win = window(rows[i+2:], profile.proc)
    if win:
        report.update(firefox_window=True, window_closed="closed" in win,
                      window_visible=win["shown"] and win["size"] and
                      "closed" not in win and "destroy" not in win)
    return report, h, win
