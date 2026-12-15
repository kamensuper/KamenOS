/* KamenOS kernel - PS/2 keyboard and pointing device (i8042). Input is fetched by IRQ 1 and 12 so that it can end a halt,
   and by polling as well, so that it still arrives on a machine where those interrupts do not */
#include "k.h"
#include "idle.h"

bool ps2_has_mouse, ps2_has_wheel;
int kbd_layout, kbd_layout_alt = 1;
u8 kbd_mods;
static bool caps, e0;
static kev_t q[128]; static int qh, qt;
static int m_dx, m_dy, m_fdx, m_fdy, m_btn, m_btn_usb, m_wheel;       /* m_fd*: the part of the movement that came in fast packets */
static u8 mpkt[4]; static int mlen, mneed = 3;
static u64 m_last;
static int rep_code = -1; static u16 rep_out; static u64 rep_next; static int rep_delay = 400, rep_rate = 30;

static bool wait_in(void) { for (int i = 0; i < 20000; i++) { if (!(inb(0x64) & 2)) return true; io_wait(); } return false; }
static int rd(int ms) {
    for (u64 t = time_us() + (u64)ms * 1000;;) {
        if (inb(0x64) & 1) return inb(0x60);
        if (time_us() > t) return -1;
        cpu_pause();
    }
}
static void cmd(u8 c) { wait_in(); outb(0x64, c); }
static void dat(u8 d) { wait_in(); outb(0x60, d); }
static int mouse_cmd(u8 c) {
    for (int tries = 0; tries < 2; tries++) {
        cmd(0xD4); dat(c);
        for (int i = 0; i < 4; i++) { int r = rd(120); if (r == 0xFA) return 0; if (r == 0xFE || r < 0) break; }
    }
    return -1;
}
static void flush(void) { for (int i = 0; i < 64 && (inb(0x64) & 1); i++) { inb(0x60); io_wait(); } }

/* bytes wait here between whoever took them from the controller (an interrupt or the poll) and ps2_poll, which makes sense of them */
static u16 raw[256]; static volatile u32 raw_h; static u32 raw_t;     /* the byte; bit 8 is set when it came from the pointer */
static bool port_ok, irqs_on;
static irq_health_t health;
static volatile u32 irq_got[2];                                       /* interrupts that brought input, by line: 0 keyboard, 1 pointer */
static int fetch(bool polled) {                                       /* interrupts must be off */
    int n = 0, seen = 0;
    if (!port_ok) return 0;                                           /* an empty port reads as all ones, which would pass for input without end */
    for (; n < 64; n++) {
        u8 st = inb(0x64);
        if (!(st & 1)) break;
        int dev = (st & 0x20) ? 1 : 0;
        u16 v = (u16)(inb(0x60) | (dev << 8));
        seen |= 1 << dev;
        if (raw_h - raw_t < (u32)ARRAY_LEN(raw)) raw[raw_h++ % ARRAY_LEN(raw)] = v;
    }
    if (polled && irqs_on)                                            /* an interrupt should have fetched these; one find per poll, however many bytes */
        for (int dev = 0; dev < 2; dev++) if (seen & (1 << dev)) irq_health_polled(&health, dev);
    return n;
}
static void kbd_irq(void) { irq_health_irq(&health, 0); if (fetch(false)) irq_got[0]++; }
static void aux_irq(void) { irq_health_irq(&health, 1); if (fetch(false)) irq_got[1]++; }
static bool irq_test(int dev) {                                       /* make the device answer and see whether its interrupt brings the answer */
    u32 n0 = irq_got[dev];
    if (dev) { cmd(0xD4); dat(0xE6); } else dat(0xEE);                /* pointer: 1:1 scaling, which it has already; keyboard: echo */
    for (u64 t = time_us(); time_us() - t < 200000 && irq_got[dev] == n0;) cpu_pause();
    return irq_got[dev] != n0;
}
static void irqs_start(int cfg) {
    irq_install(1, kbd_irq); irq_install(12, aux_irq);
    cmd(0x60); dat((u8)(cfg | (ps2_has_mouse ? 3 : 1)));
    irqs_on = irq_test(0) && (!ps2_has_mouse || irq_test(1));
    if (!irqs_on) { cmd(0x60); dat((u8)cfg); }                        /* back to polling alone */
    sleep_ms(20);                                                     /* let the answers finish arriving, then drop them */
    u64 fl = irq_save();
    flush(); raw_t = raw_h; mlen = 0;
    irq_restore(fl);
}
bool ps2_pending(void) { return qh != qt || raw_h != raw_t || (port_ok && (inb(0x64) & 1)); }
bool ps2_wakes(void) { return irqs_on && irq_health_ok(&health); }
u64 ps2_next_wake(void) { return rep_code >= 0 ? rep_next : WAKE_NEVER; }

void kbd_set_repeat(int delay_ms, int rate_hz) { rep_delay = CLAMP(delay_ms, 150, 1500); rep_rate = CLAMP(rate_hz, 2, 60); }

void ps2_init(bool irqs) {
    port_ok = inb(0x64) != 0xFF;                        /* all ones: there is no controller behind the port */
    if (!port_ok) { klog("ps2: no controller in this machine; a keyboard and a pointer can only come from USB"); return; }
    cmd(0xAD); cmd(0xA7); flush();
    cmd(0x20); int cfg = rd(100);
    if (cfg < 0) cfg = 0x45;
    cfg = (cfg | 0x40) & ~0x33;                         /* translation on, IRQs off while the devices are set up, both clocks enabled */
    cmd(0x60); dat((u8)cfg);
    cmd(0xAE); cmd(0xA8); flush();
    if (mouse_cmd(0xFF) == 0) {
        int a = rd(1200), b = rd(200);
        if (a == 0xAA || b == 0x00 || a == 0x00) {
            ps2_has_mouse = true;
            mouse_cmd(0xF6);
            mouse_cmd(0xF3); mouse_cmd(200); mouse_cmd(0xF3); mouse_cmd(100); mouse_cmd(0xF3); mouse_cmd(80);
            if (mouse_cmd(0xF2) == 0 && rd(120) == 3) { ps2_has_wheel = true; mneed = 4; }
            mouse_cmd(0xF3); mouse_cmd(100);
            mouse_cmd(0xE8); mouse_cmd(3);
            mouse_cmd(0xF4);
        }
    }
    flush();
    if (irqs) irqs_start(cfg);
    klog("ps2: keyboard ready, pointer %s%s, input %s", ps2_has_mouse ? "present" : "not found (use mouse keys: Ctrl+Alt+M)", ps2_has_wheel ? " with wheel" : "",
         irqs_on ? "by interrupt" : !irqs ? "polled" : "polled (its interrupts did not arrive)");
}

/* scancode set 1 -> ASCII for the three built-in layouts; Russian entries are code points */
static const char us_lo[] = "\0\0331234567890-=\b\tqwertyuiop[]\n\0asdfghjkl;'`\0\\zxcvbnm,./\0*\0 ";
static const char us_hi[] = "\0\033!@#$%^&*()_+\b\tQWERTYUIOP{}\n\0ASDFGHJKL:\"~\0|ZXCVBNM<>?\0*\0 ";
static const char dv_lo[] = "\0\0331234567890[]\b\t',.pyfgcrl/=\n\0aoeuidhtns-`\0\\;qjkxbmwvz\0*\0 ";
static const char dv_hi[] = "\0\033!@#$%^&*(){}\b\t\"<>PYFGCRL?+\n\0AOEUIDHTNS_~\0|:QJKXBMWVZ\0*\0 ";
static const u16 ru_lo[58] = { 0, 27, '1', '2', '3', '4', '5', '6', '7', '8', '9', '0', '-', '=', 8, 9,
    0x439, 0x446, 0x443, 0x43A, 0x435, 0x43D, 0x433, 0x448, 0x449, 0x437, 0x445, 0x44A, 10, 0,
    0x444, 0x44B, 0x432, 0x430, 0x43F, 0x440, 0x43E, 0x43B, 0x434, 0x436, 0x44D, 0x451, 0, '\\',
    0x44F, 0x447, 0x441, 0x43C, 0x438, 0x442, 0x44C, 0x431, 0x44E, '.', 0, '*', 0, ' ' };
static const u16 ru_hi_sym[14] = { 0, 27, '!', '"', 0xB9, ';', '%', ':', '?', '*', '(', ')', '_', '+' };
static u16 ru_upper(u16 c) { return c == 0x451 ? 0x401 : c >= 0x430 && c <= 0x44F ? c - 0x20 : c; }

static void push(u16 code, int down) {
    int n = (qh + 1) % ARRAY_LEN(q);
    if (n == qt) return;
    q[qh] = (kev_t){ code, kbd_mods, (u8)down }; qh = n;
}
static u16 translate(int sc) {
    bool sh = kbd_mods & MOD_SHIFT;
    if (sc >= 58) return 0;
    if (kbd_mods & (MOD_CTRL | MOD_ALT | MOD_SUPER)) return (u16)(u8)us_lo[sc];      /* shortcuts always use Latin keys */
    if (kbd_layout == 1) {
        u16 c = ru_lo[sc];
        if (c >= 0x400) return (sh != caps) ? ru_upper(c) : c;
        if (sh) return sc < 14 ? ru_hi_sym[sc] : sc == 53 ? ',' : sc == 43 ? '/' : c;
        return c;
    }
    const char *lo = kbd_layout == 2 ? dv_lo : us_lo, *hi = kbd_layout == 2 ? dv_hi : us_hi;
    char c = lo[sc];
    if (c >= 'a' && c <= 'z') return (u16)((sh != caps) ? c - 32 : c);
    return (u16)(u8)(sh ? hi[sc] : c);
}
static void key_byte(u8 b) {
    if (b == 0xE0) { e0 = true; return; }
    if (b == 0xE1) return;
    int down = !(b & 0x80), sc = b & 0x7F; u16 out = 0;
    if (e0) {
        e0 = false;
        switch (sc) {
        case 0x48: out = K_UP; break;   case 0x50: out = K_DOWN; break; case 0x4B: out = K_LEFT; break; case 0x4D: out = K_RIGHT; break;
        case 0x47: out = K_HOME; break; case 0x4F: out = K_END; break;  case 0x49: out = K_PGUP; break; case 0x51: out = K_PGDN; break;
        case 0x52: out = K_INS; break;  case 0x53: out = K_DEL; break;  case 0x1C: out = '\n'; break;   case 0x35: out = '/'; break;
        case 0x1D: out = K_CTRL; break; case 0x38: out = K_ALT; break;  case 0x5B: case 0x5C: out = K_SUPER; break; case 0x5D: out = K_MENU; break;
        default: return;
        }
    } else {
        switch (sc) {
        case 0x2A: case 0x36: out = K_SHIFT; break;
        case 0x1D: out = K_CTRL; break;
        case 0x38: out = K_ALT; break;
        case 0x3A: out = K_CAPS; if (down) caps = !caps; break;
        case 0x57: out = K_F11; break; case 0x58: out = K_F12; break;
        default:
            if (sc >= 0x3B && sc <= 0x44) out = (u16)(K_F1 + sc - 0x3B);
            else if (sc >= 0x47 && sc <= 0x53 && sc != 0x4A && sc != 0x4E) {          /* keypad as navigation cluster */
                static const u16 kp[] = { K_HOME, K_UP, K_PGUP, 0, K_LEFT, 0, K_RIGHT, 0, K_END, K_DOWN, K_PGDN, K_INS, K_DEL };
                out = kp[sc - 0x47];
            } else if (sc == 0x4A) out = '-'; else if (sc == 0x4E) out = '+';
            else out = translate(sc);
        }
    }
    u8 bit = out == K_SHIFT ? MOD_SHIFT : out == K_CTRL ? MOD_CTRL : out == K_ALT ? MOD_ALT : out == K_SUPER ? MOD_SUPER : 0;
    if (bit) {
        u8 before = kbd_mods;
        if (down) kbd_mods |= bit; else kbd_mods &= ~bit;
        if (down && kbd_layout_alt >= 0 && (kbd_mods & (MOD_ALT | MOD_SHIFT)) == (MOD_ALT | MOD_SHIFT) && before != kbd_mods && !(kbd_mods & MOD_CTRL)) {
            static int primary = 0;
            if (kbd_layout != kbd_layout_alt) { primary = kbd_layout; kbd_layout = kbd_layout_alt; } else kbd_layout = primary;
        }
    }
    if (!out) return;
    int id = sc | (out >= K_UP ? 0x100 : 0);
    if (down) {
        if (rep_code == id) return;                                   /* ignore the keyboard's own typematic repeat */
        if (!bit && out != K_CAPS) { rep_code = id; rep_out = out; rep_next = time_ms() + rep_delay; }
    } else if (rep_code == id) rep_code = -1;
    push(out, down);
}
static void mouse_byte(u8 b) {
    u64 now = time_ms();
    if (now - m_last > 250) mlen = 0;                                  /* resynchronise after a gap */
    m_last = now;
    if (mlen == 0 && !(b & 0x08)) return;
    mpkt[mlen++] = b;
    if (mlen < mneed) return;
    mlen = 0;
    if (mpkt[0] & 0xC0) return;
    int px = (int)mpkt[1] - ((mpkt[0] & 0x10) ? 256 : 0), py = -((int)mpkt[2] - ((mpkt[0] & 0x20) ? 256 : 0));
    m_dx += px; m_dy += py;
    /* speed is judged per packet: several slow packets read in one frame must not add up to a fast one */
    if ((px < 0 ? -px : px) + (py < 0 ? -py : py) > 10) { m_fdx += px; m_fdy += py; }
    m_btn = mpkt[0] & 7;
    if (mneed == 4) m_wheel += (i8)mpkt[3];
}
void ps2_poll(void) {
    u16 got[ARRAY_LEN(raw)]; int n = 0;
    u64 fl = irq_save();
    fetch(true);
    while (raw_t != raw_h) got[n++] = raw[raw_t++ % ARRAY_LEN(raw)];
    irq_restore(fl);
    for (int i = 0; i < n; i++) { if (got[i] & 0x100) mouse_byte((u8)got[i]); else key_byte((u8)got[i]); }
    if (rep_code >= 0 && time_ms() >= rep_next) { rep_next = time_ms() + 1000 / rep_rate; push(rep_out, 1); }
}
bool kbd_get(kev_t *e) { if (qt == qh) return false; *e = q[qt]; qt = (qt + 1) % ARRAY_LEN(q); return true; }
void mouse_get(int *dx, int *dy, int *fdx, int *fdy, int *buttons, int *wheel) {
    *dx = m_dx; *dy = m_dy; *fdx = m_fdx; *fdy = m_fdy; *buttons = m_btn | m_btn_usb; *wheel = m_wheel;
    m_dx = m_dy = m_fdx = m_fdy = m_wheel = 0;
}

/* ---- input from USB devices: it joins the key queue and the pointer movement above, so nothing further up tells the two apart ---- */
#define USB_FAST 40                                                   /* why: the PS/2 pointer is set to 8 counts per mm above, and a mouse of 800 counts per inch
                                                                         makes four times that; 800 is an assumption, a mouse does not state its resolution */
void input_key(u16 sc, bool down) {                                   /* a set 1 scancode; bit 8: one of the keys PS/2 sends with an E0 prefix */
    bool was = e0;                                                    /* a PS/2 key may be between its own two bytes */
    e0 = sc & 0x100;
    key_byte((u8)((sc & 0x7F) | (down ? 0 : 0x80)));
    e0 = was;
}
void input_mouse(int dx, int dy, int wheel) {                         /* dy and wheel as mouse_get gives them: down the screen, towards the user */
    m_dx += dx; m_dy += dy; m_wheel += wheel;
    if ((dx < 0 ? -dx : dx) + (dy < 0 ? -dy : dy) > USB_FAST) { m_fdx += dx; m_fdy += dy; }
}
void input_buttons(int held) { m_btn_usb = held & 7; }               /* of all USB mice together; bit 0 left, 1 right, 2 middle */
