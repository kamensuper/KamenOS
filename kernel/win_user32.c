/*
 * USER32 compatibility for a single Win64 lab process.
 *
 * No calls across the privilege boundary use C pointers. Every object handed
 * back to Win64 is a small opaque token, a checked user VA, or a scalar. A
 * guest window proc is NEVER called as kernel code: the trap dispatcher
 * tail-calls it in user mode with the caller's Win64 shadow area intact.
 */
#include "win_user32.h"
#include "win_gui.h"
#include "win_user32_display.h"
#include "kwin_userobjects.h"
#include "kwin_nls.h"
#include "kwin_winrt.h"
#include "kwin_message.h"

/* Sign-extended HWND_MESSAGE, not an ordinary HWND or HWND_BROADCAST. */
#define MESSAGE_PARENT (UINT64_MAX-2)

enum {
    QS_KEY = 1, QS_MOUSEMOVE = 2, QS_MOUSEBUTTON = 4, QS_POST = 8,
    QS_TIMER = 0x10, QS_PAINT = 0x20, QS_ALLPOST = 0x100,
    QS_POSTED = QS_POST | QS_ALLPOST, QS_VALID = 0x1dff,
    MWMO_WAITALL = 1, MWMO_ALERTABLE = 2, MWMO_INPUTAVAILABLE = 4,
    WAIT_TIMEOUT = 258,
    CLASS_CAP = 16, CLASS_LEN = 96, TITLE_LEN = 120, EXTRA_LEN = 128,
    QUEUE_CAP = 64, TIMER_CAP = 16, CREATE_BYTES = 512, FRAME_CAP = 32,
    PROP_CAP = 32, REGISTERED_CAP = 32, KEY_LEN = 256,
    SYNC_NCCREATE = 1, SYNC_CREATE, SYNC_DESTROY, SYNC_NCDESTROY, SYNC_UPDATE, SYNC_MONITOR,
    DESKTOP = 0x20000001, HWND_BASE = 0x21000000, MONITOR = 0x22000001,
    WM_CREATE = 1, WM_DESTROY = 2, WM_SIZE = 5, WM_SETFOCUS = 7,
    WM_KILLFOCUS = 8, WM_SETTEXT = 12, WM_GETTEXT = 13, WM_GETTEXTLENGTH = 14,
    WM_PAINT = 15, WM_CLOSE = 16, WM_QUIT = 18, WM_SHOWWINDOW = 24,
    WM_NCCREATE = 0x81, WM_NCDESTROY = 0x82,
    WM_KEYDOWN = 0x100, WM_KEYUP = 0x101, WM_CHAR = 0x102,
    WM_TIMER = 0x113, WM_MOUSEMOVE = 0x200, WM_MOUSELAST = 0x20e,
    WS_VISIBLE = 0x10000000, WS_CHILD = 0x40000000,
    ERROR_INVALID_HANDLE = 6, ERROR_NOT_ENOUGH_MEMORY = 8,
    ERROR_INVALID_PARAMETER = 87, ERROR_INVALID_ADDRESS = 487,
    ERROR_NOACCESS = 998, ERROR_INVALID_WINDOW_HANDLE = 1400,
    ERROR_CANNOT_FIND_WND_CLASS = 1407, ERROR_WINDOW_OF_OTHER_THREAD = 1408,
    ERROR_CLASS_ALREADY_EXISTS = 1410, ERROR_CLASS_DOES_NOT_EXIST = 1411,
    ERROR_CLASS_HAS_WINDOWS = 1412, ERROR_INVALID_INDEX = 1413,
    ERROR_INVALID_MONITOR_HANDLE = 1461,
    ERROR_NOT_ENOUGH_QUOTA = 1816, ERROR_NOT_SUPPORTED = 50
};

/* Fixed Win64 layout including explicit zeroed padding: do not copy a
 * compiler-padded kernel object to the guest. The assertions also catch a
 * misconfigured freestanding build. */
typedef struct { i32 left, top, right, bottom; } rectangle;
typedef struct { i32 x, y; } point;
typedef struct {
    u32 size;
    rectangle monitor, work;
    u32 flags;
    union { u16 wide[32]; char narrow[32]; } device;
} monitor_info;
typedef struct { u64 hwnd, value; u16 key[KEY_LEN]; } property;
_Static_assert(sizeof(rectangle) == 16 && sizeof(monitor_info) == 104 &&
               offsetof(monitor_info, device) == 40, "Win64 MONITORINFOEXW");
_Static_assert(FRAME_CAP * sizeof(rectangle) <= KWIN_VM_PAGE_SIZE,
               "independent monitor clip per callback depth");
typedef struct {
    u64 hwnd;
    u32 msg, pad;
    u64 wp, lp;
    u32 time;
    i32 x, y;
    u32 reserved;
} message;
/* These queue tags belong to the supervisor. They must never escape in
 * the public Win64 MSG padding, including across PM_NOREMOVE and reentry. */
typedef struct { message body; u32 category, changed; } queued;
typedef struct {
    u64 dc;
    u32 erase;
    rectangle update;
    u32 restore, incremental;
    u8 reserved[32], pad[4];
} paint_info;
typedef struct {
    u32 cb_or_style, style;
    u64 proc;
    i32 class_extra, window_extra;
    u64 instance, icon, cursor, background, menu, name, small_icon;
} class_data;
typedef struct {
    u64 param, instance, menu, parent;
    i32 cy, cx, y, x;
    u32 style, pad0;
    u64 title, classname;
    u32 exstyle, pad1;
    u16 name[CLASS_LEN], text[TITLE_LEN];
} create_data;
_Static_assert(sizeof(message) == 48 && offsetof(message, wp) == 16 &&
               offsetof(message, x) == 36, "Win64 MSG");
_Static_assert(sizeof(paint_info) == 72 && offsetof(paint_info, update) == 12,
               "Win64 PAINTSTRUCT");
_Static_assert(sizeof(class_data) == 80 && offsetof(class_data, small_icon) == 72,
               "Win64 WNDCLASS/WNDCLASSEX");
_Static_assert(sizeof(create_data) == CREATE_BYTES && offsetof(create_data, name) == 80,
               "Win64 CREATESTRUCT");
_Static_assert(CREATE_BYTES * KWG_WINDOWS <= KWIN_VM_PAGE_SIZE,
               "one reserved page for creation messages");
_Static_assert((unsigned)KWU_END <= (unsigned)KNLS_GetStringTypeW &&
               (unsigned)KNLS_GetCPInfo < (unsigned)KUO_GetProcessWindowStation &&
               (unsigned)KUO_GetUserObjectInformationW < (unsigned)KWR_WindowsCreateStringReference &&
               (unsigned)KWR_RoGetActivationFactory < (unsigned)KWMSG_FormatMessageA &&
               (unsigned)KWMSG_FormatMessageA < (unsigned)KWR_CoInitializeEx &&
               KWR_CoInitialize < KWU_COMPLETE, "USER32 selector allocation");
_Static_assert(FRAME_CAP * sizeof(rectangle)+CLASS_CAP * CLASS_LEN * sizeof(u16) <=
               KWIN_VM_PAGE_SIZE, "monitor and class-name scratch fit");

typedef struct {
    u64 proc, instance, icon, cursor, background, small_icon;
    u32 style;
    u16 name[CLASS_LEN], atom, extra;
} winclass;
typedef struct {
    winclass *cls;
    u64 hwnd, proc, userdata, id, paint_dc, position;
    u32 style, exstyle;
    u16 title[TITLE_LEN];
    u8 extra[EXTRA_LEN];
    rectangle dirty;
    bool visible, erase, closing, close_pending, updating, paint_new, message_only;
    u32 close_changed;
} window;
typedef struct {
    u64 hwnd, id, proc, due;
    u32 interval;
    bool seen;
} timer;

typedef struct {
    u64 rsp, rip, caller, hwnd, value, lp, proc;
    u32 phase;
} continuation;

extern const u8 kwu_guest_gate[KWIN_VM_PAGE_SIZE];
bool kwu_map_callbacks(kwin_vm *vm) {
    return kwin_vm_map(vm, KWU_GATE_VA, KWIN_VM_PAGE_SIZE, KWIN_VM_R | KWIN_VM_X,
                       kwu_guest_gate, KWIN_VM_PAGE_SIZE) &&
           kwin_vm_map(vm, KWU_DISPLAY_VA, KWIN_VM_PAGE_SIZE, KWIN_VM_R | KWIN_VM_W,
                       NULL, 0);
}

/* Only the current synchronous process owns this state. Lifetime ends on
 * exit, fault, or timeout. No nested process and no cross-VM dispatch. */
static struct {
    kwin_vm *vm;
    kwu_target_fn approved;
    void *guard;
    winclass classes[CLASS_CAP];
    window windows[KWG_WINDOWS];
    timer timers[TIMER_CAP];
    property properties[PROP_CAP];
    u16 registered[REGISTERED_CAP][KEY_LEN];
    queued queue[QUEUE_CAP];
    u32 count, next_atom, next_timer, quit_code, last_time, pos;
    u64 focus, next_position;
    bool quit, waiting;
    u32 quit_changed;
    u64 wait_started;
    kwu_counters counters;
    continuation frames[FRAME_CAP];
    u32 depth;
    u8 key_state[256], physical[256], pressed[256];
} u;
static u32 generation;

static bool err(kwu_result *out, u32 error) {
    u.counters.rejected++;
    out->error = error;
    return true; /* handled API error, not a bad syscall */
}
static bool ret(kwu_result *out, u64 value) {
    out->value = value;
    return true;
}
static bool read_at(void *dst, u64 address, size_t size) {
    return kwin_vm_read(u.vm, dst, address, size);
}
static bool write_at(u64 address, const void *src, size_t size) {
    return kwin_vm_write(u.vm, address, src, size);
}
static bool writable(u64 address, size_t size) {
    return kwin_vm_check(u.vm, address, size, KWIN_VM_W);
}
static bool executable(u64 address) {
    return kwin_vm_check(u.vm, address, 1, KWIN_VM_R | KWIN_VM_X);
}
/* A return address may be anywhere inside the verified caller's RX code;
 * a function registered or invoked as a callback requires its own grant. */
static bool callable(u64 address) {
    return executable(address) && !kwin_vm_check(u.vm,address,1,KWIN_VM_W) &&
        (!u.approved || (u.guard && u.approved(u.guard,u.vm,address)));
}
static bool string_at(u16 *dst, u32 cap, u64 address) {
    if (address < KWIN_VM_LOW || address >= KWIN_VM_END) return false;
    /* Do not read past the terminator, even when it ends exactly at the
     * boundary of a checked mapping. No truncation of hostile class names. */
    for (u32 i = 0; i < cap; i++) {
        if (!read_at(&dst[i], address + 2u * i, 2)) return false;
        if (!dst[i]) return true;
    }
    return false;
}
static u32 length(const u16 *s) {
    u32 n = 0;
    while (s[n]) n++;
    return n;
}
static u16 fold(u16 v) { return v >= 'A' && v <= 'Z' ? (u16)(v + 32) : v; }
static bool equal(const u16 *a, const u16 *b) {
    while (*a && fold(*a) == fold(*b)) { a++; b++; }
    return fold(*a) == fold(*b);
}
static bool copy_text(kwu_result *out, const u16 *src, u64 dest, i32 capacity) {
    if (capacity <= 0) return ret(out, 0);
    u32 n = length(src);
    if (n >= (u32)capacity) n = (u32)capacity - 1;
    u16 text[MAX(TITLE_LEN, CLASS_LEN)];
    memcpy(text, src, n * 2u);
    text[n] = 0;
    if (!write_at(dest, text, (n + 1u) * 2u)) return err(out, ERROR_NOACCESS);
    return ret(out, n);
}
static window *lookup(u64 hwnd) {
    if (hwnd) for (u32 i = 0; i < KWG_WINDOWS; i++)
        if (u.windows[i].hwnd == hwnd) return &u.windows[i];
    return NULL;
}
static window *live(u64 hwnd) {
    window *w = lookup(hwnd);
    return w && !w->closing ? w : NULL;
}
static winclass *find_class(u64 key, u64 instance, bool any_instance) {
    u16 name[CLASS_LEN];
    if (!key || (key > 0xffff && !string_at(name, CLASS_LEN, key))) return NULL;
    for (u32 i = 0; i < CLASS_CAP; i++) {
        winclass *c = &u.classes[i];
        if (!c->atom || (!any_instance && instance != c->instance)) continue;
        if (key <= 0xffff ? key == c->atom : equal(name, c->name)) return c;
    }
    return NULL;
}
static rectangle client(u64 hwnd) {
    rectangle r = {0};
    window *w = lookup(hwnd);
    if (!w || !w->message_only) kwg_client(hwnd == DESKTOP ? 0 : hwnd, &r.right, &r.bottom);
    return r;
}
static bool empty(rectangle r) {
    return r.right <= r.left || r.bottom <= r.top;
}
static void invalidate(window *w, rectangle r, bool erase) {
    rectangle b = client(w->hwnd);
    r.left = MAX(0, r.left); r.top = MAX(0, r.top);
    r.right = MIN(b.right, r.right); r.bottom = MIN(b.bottom, r.bottom);
    if (empty(r)) return;
    if (empty(w->dirty)) { w->dirty = r; w->paint_new = true; }
    else {
        w->dirty.left = MIN(w->dirty.left, r.left);
        w->dirty.top = MIN(w->dirty.top, r.top);
        w->dirty.right = MAX(w->dirty.right, r.right);
        w->dirty.bottom = MAX(w->dirty.bottom, r.bottom);
    }
    w->erase |= erase;
}
static void invalidate_all(window *w) {
    w->dirty = client(w->hwnd);
    w->erase = true;
    w->paint_new = true;
}
static void validate_all(window *w) {
    w->dirty = (rectangle){0};
    w->erase = false;
    w->paint_new = false;
}

static message make_msg(u64 hwnd, u32 msg, u64 wp, u64 lp) {
    return (message){ .hwnd = hwnd, .msg = msg, .wp = wp, .lp = lp,
                      .time = (u32)time_ms() };
}
static void remove_at(u32 i) {
    --u.count;
    if (i < u.count) memmove(&u.queue[i], &u.queue[i+1],
                              (u.count - i) * sizeof(u.queue[0]));
}
static u32 queue_kind(u32 msg, bool native) {
    if (!native) return QS_POSTED;
    if (msg == WM_KEYDOWN || msg == WM_KEYUP || msg == 0x104 || msg == 0x105)
        return QS_KEY;
    if (msg == WM_MOUSEMOVE) return QS_MOUSEMOVE;
    if (msg > WM_MOUSEMOVE && msg <= WM_MOUSELAST) return QS_MOUSEBUTTON;
    return QS_POSTED;
}
static bool enqueue(message m, bool native) {
    u32 category = queue_kind(m.msg, native);
    queued item = {.body = m, .category = category, .changed = category};
    if (native && u.count && (m.msg == WM_MOUSEMOVE || m.msg == WM_SIZE)) {
        queued *last = &u.queue[u.count-1];
        if (last->body.hwnd == m.hwnd && last->body.msg == m.msg && last->category == category) {
            *last = item;
            return true;
        }
    }
    if (u.count >= QUEUE_CAP) { u.counters.dropped++; return false; }
    u.queue[u.count++] = item;
    return true;
}
static void key_event(u8 *state, const message *m, bool hardware) {
    u32 vk; bool down;
    switch (m->msg) {
    case WM_KEYDOWN: case WM_KEYUP: case 0x104: case 0x105:
        if (m->wp > 255) return;
        vk = (u32)m->wp; down = !(m->msg & 1);
        break;
    case 0x201: case 0x202: vk = 1; down = m->msg == 0x201; break;
    case 0x204: case 0x205: vk = 2; down = m->msg == 0x204; break;
    case 0x207: case 0x208: vk = 4; down = m->msg == 0x207; break;
    default: return;
    }
    if (down && !(state[vk] & 0x80)) {
        if (hardware) u.pressed[vk] = 1;
        if (vk == 0x14 || vk == 0x90 || vk == 0x91) state[vk] ^= 1;
    }
    state[vk] = (u8)((state[vk] & 1) | (down ? 0x80 : 0));
}
static void reset_input(void) {
    memset(u.key_state, 0, sizeof u.key_state);
    memset(u.physical, 0, sizeof u.physical);
    memset(u.pressed, 0, sizeof u.pressed);
}
static bool native_event(u64 hwnd, u32 msg, u64 wp, u64 lp) {
    window *w = live(hwnd);
    if (!u.vm || !w || w->message_only) return false;
    if (msg == WM_SIZE || msg == WM_PAINT) invalidate_all(w);
    if (msg == WM_PAINT) return true;
    if (msg == WM_SETFOCUS) { u.focus = hwnd; w->position = ++u.next_position; }
    if (msg == WM_KILLFOCUS && u.focus == hwnd) { u.focus = 0; reset_input(); }
    /* A flood of pointer motion must never make the close button inert. */
    if (msg == WM_CLOSE) {
        w->close_pending = true; w->close_changed = QS_POSTED;
        return true;
    }
    message m = make_msg(hwnd, msg, wp, lp);
    if (msg >= WM_MOUSEMOVE && msg <= WM_MOUSELAST) {
        m.x = (i16)lp;
        m.y = (i16)(lp >> 16);
#ifdef KWG_GEOMETRY_API
        if (msg != 0x20a && msg != 0x20e) {
            i32 x = 0, y = 0;
            if (kwg_client_origin(hwnd, &x, &y)) {
                m.x = (i32)((u32)m.x + (u32)x);
                m.y = (i32)((u32)m.y + (u32)y);
            }
        }
#endif
    }
    key_event(u.physical, &m, true);
    if ((msg >= WM_KEYDOWN && msg <= WM_CHAR) ||
        (msg >= WM_MOUSEMOVE && msg <= WM_MOUSELAST)) u.counters.input++;
    return enqueue(m, true);
}

bool kwu_open(kwin_vm *vm) {
    if (!vm || u.vm || !kwin_vm_check(vm, KWU_GATE_VA, KWIN_VM_PAGE_SIZE,
                                        KWIN_VM_R | KWIN_VM_X) ||
        kwin_vm_check(vm, KWU_GATE_VA, 1, KWIN_VM_W) ||
        !kwin_vm_check(vm, KWU_SCRATCH_VA, KWIN_VM_PAGE_SIZE,
                                        KWIN_VM_R | KWIN_VM_W) ||
        kwin_vm_check(vm, KWU_SCRATCH_VA, 1, KWIN_VM_X) ||
        !kwin_vm_check(vm, KWU_DISPLAY_VA, KWIN_VM_PAGE_SIZE, KWIN_VM_R | KWIN_VM_W) ||
        kwin_vm_check(vm, KWU_DISPLAY_VA, 1, KWIN_VM_X)) return false;
    memset(&u, 0, sizeof u);
    u.vm = vm;
    u.next_atom = 0xc000;
    u.next_timer = 0x1000;
    kwg_bind(native_event);
    kwg_bind_vm(vm);
    return true;
}
bool kwu_open_guarded(kwin_vm *vm,kwu_target_fn approved,void *ctx) {
    if (!approved || !ctx || !kwin_vm_cr3(vm) || !kwu_open(vm)) return false;
    u.approved=approved;
    u.guard=ctx;
    return true;
}
void kwu_close(kwin_vm *vm) {
    if (!vm || u.vm != vm) return;
    kwg_bind(NULL);
    memset(&u, 0, sizeof u);
}
void kwu_stats(kwin_vm *vm, kwu_counters *out) {
    if (out) {
        *out = vm && vm == u.vm ? u.counters : (kwu_counters){0};
        if (vm && vm == u.vm) out->depth = u.depth;
    }
}

static bool register_class(kwu_result *out, u64 address, bool extended) {
    class_data d = {0};
    if (!read_at(&d, address, extended ? sizeof d : offsetof(class_data, small_icon)))
        return err(out, ERROR_NOACCESS);
    if (extended && d.cb_or_style != sizeof d) return err(out, ERROR_INVALID_PARAMETER);
    if (!callable(d.proc)) return err(out, ERROR_INVALID_ADDRESS);
    if (d.class_extra || d.window_extra < 0 || d.window_extra > EXTRA_LEN || d.menu)
        return err(out, ERROR_NOT_SUPPORTED);
    winclass fresh = { .proc = d.proc, .instance = d.instance, .extra = (u16)d.window_extra,
        .style = extended ? d.style : d.cb_or_style, .icon = d.icon, .cursor = d.cursor,
        .background = d.background, .small_icon = d.small_icon };
    if (!string_at(fresh.name, CLASS_LEN, d.name)) return err(out, ERROR_NOACCESS);
    if (!fresh.name[0]) return err(out, ERROR_INVALID_PARAMETER);
    if (find_class(d.name, d.instance, false)) return err(out, ERROR_CLASS_ALREADY_EXISTS);
    for (u32 i = 0; i < CLASS_CAP && u.next_atom <= 0xffff; i++) {
        if (u.classes[i].atom) continue;
        fresh.atom = (u16)u.next_atom++;
        u.classes[i] = fresh;
        return ret(out, fresh.atom);
    }
    return err(out, ERROR_NOT_ENOUGH_QUOTA);
}
static bool unregister_class(kwu_result *out, u64 key, u64 instance) {
    winclass *c = find_class(key, instance, false);
    if (!c) return err(out, ERROR_CLASS_DOES_NOT_EXIST);
    for (u32 i = 0; i < KWG_WINDOWS; i++)
        if (u.windows[i].cls == c) return err(out, ERROR_CLASS_HAS_WINDOWS);
    memset(c, 0, sizeof *c);
    return ret(out, 1);
}
/* The probe before RegisterClassW is normal control flow in the hidden
 * event-window path. Copy the name to the guest scratch slice belonging to
 * this class, not to an arbitrary original caller buffer or a kernel VA.
 * The copy is strictly output: only the supervisor array is authoritative. */
static bool class_info(kwu_result *out, const u64 *a) {
    winclass *c=find_class(a[1],a[0],false);
    if (!c) { out->error=ERROR_CLASS_DOES_NOT_EXIST; return ret(out,0); }
    const u64 name=KWU_DISPLAY_VA+FRAME_CAP*sizeof(rectangle)+
                   (u64)(c-u.classes)*sizeof c->name;
    const u32 bytes=offsetof(class_data,small_icon);
    if (!writable(a[2],bytes) || !writable(name,sizeof c->name)) return err(out,ERROR_NOACCESS);
    if (a[2]<name+sizeof c->name && name<a[2]+bytes) return err(out,ERROR_INVALID_PARAMETER);
    const class_data data={.cb_or_style=c->style,.proc=c->proc,.window_extra=c->extra,
        .instance=c->instance,.icon=c->icon,.cursor=c->cursor,
        .background=c->background,.name=name};
    if (!write_at(name,c->name,sizeof c->name) || !write_at(a[2],&data,bytes)) return false;
    return ret(out,c->atom);
}
static bool class_attribute(kwu_result *out, const u64 *a, bool word) {
    window *w=lookup(a[0]);
    if (!w) return err(out,ERROR_INVALID_WINDOW_HANDLE);
    const winclass *c=w->cls;
    const i32 index=(i32)a[1];
    if (word && index!=-32) return err(out,ERROR_INVALID_INDEX);
    switch (index) {
    case -32: return ret(out,c->atom); /* GCW_ATOM */
    case -34: return ret(out,c->small_icon);
    case -26: return ret(out,c->style);
    case -24: return ret(out,c->proc);
    case -20: case -8: return ret(out,0); /* class extra/menu are refused at registration */
    case -18: return ret(out,c->extra);
    case -16: return ret(out,c->instance);
    case -14: return ret(out,c->icon);
    case -12: return ret(out,c->cursor);
    case -10: return ret(out,c->background);
    default: return err(out,ERROR_INVALID_INDEX);
    }
}
/* FindWindowW excludes message-only windows. FindWindowExW(HWND_MESSAGE,...)
 * is their explicit lookup; both initial NULL handles search both groups.
 * Preserve enumeration order even if creation reuses a low-numbered slot. */
static bool find_window(kwu_result *out,const u64 *a,bool extended) {
    const u64 parent=extended ? a[0] : DESKTOP, after=extended ? a[1] : 0;
    const u64 key=extended ? a[2] : a[0], title_key=extended ? a[3] : a[1];
    const bool messages=parent==MESSAGE_PARENT;
    if (parent && !messages && parent!=DESKTOP)
        return live(parent) ? ret(out,0) : err(out,ERROR_INVALID_WINDOW_HANDLE);
    const window *prev=live(after);
    if (after && (!prev || prev->message_only!=messages))
        return err(out,ERROR_INVALID_WINDOW_HANDLE);
    const winclass *c=key ? find_class(key,0,true) : NULL;
    if (key && !c) return ret(out,0);
    u16 text[TITLE_LEN];
    if (title_key && !string_at(text,TITLE_LEN,title_key)) return err(out,ERROR_NOACCESS);
    const window *best=NULL;
    for (u32 j=0;j<KWG_WINDOWS;++j) {
        const window *w=&u.windows[j];
        if (!w->hwnd || w->closing || ((parent || after) && w->message_only!=messages) ||
            (prev && w->position>=prev->position) || (c && (key<=0xffff ? w->cls!=c :
                !equal(c->name,w->cls->name))) || (title_key && !equal(text,w->title))) continue;
        if (!best || w->position>best->position) best=w;
    }
    return ret(out,best ? best->hwnd : 0);
}
static bool show_window(window *w, bool visible) {
    if (w->message_only) return true; /* never visible, no native surface */
    if (w->visible == visible) return true;
    if (!kwg_show(w->hwnd, visible)) return false;
    w->visible = visible;
    if (visible) {
        w->style |= WS_VISIBLE;
        u.focus = w->hwnd;
        invalidate_all(w);
        u.counters.shown++;
    } else {
        w->style &= ~(u32)WS_VISIBLE;
        if (u.focus == w->hwnd) u.focus = 0;
    }
    (void)enqueue(make_msg(w->hwnd, WM_SHOWWINDOW, visible, 0), true);
    return true;
}
static void purge(u64 hwnd) {
    if (u.focus == hwnd) { u.focus = 0; reset_input(); }
    for (u32 i = 0; i < u.count; )
        if (u.queue[i].body.hwnd == hwnd) remove_at(i); else i++;
    for (u32 i = 0; i < TIMER_CAP; i++)
        if (u.timers[i].hwnd == hwnd) u.timers[i] = (timer){0};
}
static bool invoke(kwu_result *out, u64 proc, u64 hwnd, u32 msg, u64 wp, u64 lp);
static bool synchronous(kwu_result *out, window *w, u32 phase, u32 msg, u64 lp, u64 value) {
    if (u.depth >= FRAME_CAP) return err(out, ERROR_NOT_ENOUGH_QUOTA);
    if (!invoke(out, w->proc, w->hwnd, msg, 0, lp) || !out->proc) return false;
    out->sync = phase;
    out->value = value;
    return true;
}
static bool create_window(kwu_result *out, const u64 *a) {
    const bool message_only=a[8]==MESSAGE_PARENT;
    if ((!message_only && (a[8] || (a[3] & WS_CHILD))) || a[9])
        return err(out, ERROR_NOT_SUPPORTED);
    winclass *c = find_class(a[1], a[10], false);
    if (!c) return err(out, ERROR_CANNOT_FIND_WND_CLASS);
    u32 slot;
    for (slot = 0; slot < KWG_WINDOWS; slot++) if (!u.windows[slot].hwnd) break;
    if (slot == KWG_WINDOWS || u.depth >= FRAME_CAP || generation >= 0x00ffffff)
        return err(out, ERROR_NOT_ENOUGH_QUOTA);
    u64 base = KWU_SCRATCH_VA + CREATE_BYTES * slot;
    create_data info = { .param = a[11], .instance = a[10], .parent = a[8], .cy = (i32)a[7],
        .cx = (i32)a[6], .y = (i32)a[5], .x = (i32)a[4], .style = (u32)a[3],
        .title = base + offsetof(create_data, text),
        .classname = base + offsetof(create_data, name), .exstyle = (u32)a[0] };
    memcpy(info.name, c->name, sizeof info.name);
    if (a[2] && !string_at(info.text, TITLE_LEN, a[2])) return err(out, ERROR_NOACCESS);
    if (!write_at(base, &info, sizeof info)) return err(out, ERROR_NOACCESS);
    u64 hwnd = HWND_BASE + ++generation;
    if (info.cx == INT32_MIN) { info.cx = 640; info.cy = 400; }
    if (info.x == INT32_MIN) info.y = INT32_MIN;
    if (!message_only) {
        if (info.cx <= 0 || info.cy <= 0) return err(out, ERROR_INVALID_PARAMETER);
        if (!kwg_create(hwnd, info.text, info.x, info.y, info.cx, info.cy))
            return err(out, ERROR_NOT_ENOUGH_MEMORY);
#ifdef KWG_GEOMETRY_API
        kwg_style(hwnd, info.style);
#endif
    } else info.style &= ~(u32)WS_VISIBLE;
    window *w = &u.windows[slot];
    *w = (window){ .cls = c, .hwnd = hwnd, .proc = c->proc,
                   .style = info.style, .exstyle = info.exstyle,
                   .position = ++u.next_position, .message_only = message_only };
    memcpy(w->title, info.text, sizeof w->title);
    /* The window is addressable during creation. Do not present it until
     * the application accepts both creation messages. */
    return synchronous(out, w, SYNC_NCCREATE, WM_NCCREATE, base, hwnd);
}
static bool destroy_window(kwu_result *out, window *w, bool send_destroy, u64 value) {
    if (u.depth >= FRAME_CAP) return err(out, ERROR_NOT_ENOUGH_QUOTA);
    w->closing = true;
    w->visible = false;
    w->close_pending = false;
    if (!w->message_only) kwg_destroy(w->hwnd);
    purge(w->hwnd);
    u.counters.closed++;
    return synchronous(out, w, send_destroy ? SYNC_DESTROY : SYNC_NCDESTROY,
                       send_destroy ? WM_DESTROY : WM_NCDESTROY, 0, value);
}

/* WNDPROC returns to a user RX stub, not to the kernel and never to guest
 * scratch bytes. Keep saved continuation data in trusted memory. A new
 * 48-byte frame provides a return address + 32-byte Win64 home space, plus
 * 8 bytes of padding to preserve RSP == 8 (mod 16) at each callback. */
bool kwu_arm(kwin_vm *vm, struct regs *r, const kwu_result *out) {
    if (!vm || u.vm != vm || !r || !out || !out->sync || u.depth >= FRAME_CAP ||
        (r->cs & 3) != 3 || (r->rsp & 15) != 8 || r->rsp < KWIN_VM_LOW + 48 ||
        !callable(out->proc) || !executable(r->rip) ||
        !kwin_vm_check(vm, r->rsp - 48, 88, KWIN_VM_R | KWIN_VM_W)) return false;
    u64 caller, gate = KWU_GATE_VA;
    if (!read_at(&caller, r->rsp, sizeof caller) || !executable(caller) ||
        !write_at(r->rsp - 48, &gate, sizeof gate)) return false;
    u.frames[u.depth++] = (continuation){ .rsp = r->rsp, .rip = r->rip,
        .caller = caller, .hwnd = out->hwnd, .value = out->value,
        .lp = out->lp, .phase = out->sync, .proc = out->proc };
    if (u.depth > u.counters.peak_depth) u.counters.peak_depth = u.depth;
    r->rsp -= 48;
    r->rip = out->proc;
    r->rcx = out->hwnd;
    r->rdx = out->msg;
    r->r8 = out->wp;
    r->r9 = out->lp;
    return true;
}

bool kwu_complete(kwin_vm *vm, struct regs *r) {
    if (!vm || vm != u.vm || !r || !u.depth || (r->cs & 3) != 3 ||
        r->rax != KWU_COMPLETE || r->rip != KWU_GATE_VA + KWU_GATE_AFTER) return false;
    continuation f = u.frames[u.depth - 1];
    u64 check;
    if (r->rsp != f.rsp - 40 || !read_at(&check, f.rsp, sizeof check) ||
        check != f.caller || !executable(f.rip) || !executable(check) || !callable(f.proc)) return false;
    --u.depth;
    u.frames[u.depth] = (continuation){0};
    u64 result = r->rcx;
    r->rsp = f.rsp;
    r->rip = f.rip;
    r->rax = f.value;
    if (f.phase == SYNC_MONITOR) {
        /* One display. The guest BOOL decides whether enumeration completed. */
        r->rax = (u32)result != 0;
        return true;
    }
    window *w = lookup(f.hwnd);
    if (!w) { /* A callback may destroy its own window, then open another. */
        r->rax = 0;
        return true;
    }
    kwu_result next = {0};
    switch (f.phase) {
    case SYNC_NCCREATE:
        if (!result) {
            u.counters.cancelled++;
            if (!destroy_window(&next, w, false, 0)) return false;
        } else if (!synchronous(&next, w, SYNC_CREATE, WM_CREATE, f.lp, f.hwnd)) return false;
        break;
    case SYNC_CREATE:
        if ((i32)result == -1 || ((w->style & WS_VISIBLE) && !show_window(w, true))) {
            u.counters.cancelled++;
            if (!destroy_window(&next, w, true, 0)) return false;
        } else {
            u.counters.created++;
            return true;
        }
        break;
    case SYNC_DESTROY:
        if (!synchronous(&next, w, SYNC_NCDESTROY, WM_NCDESTROY, 0, f.value)) return false;
        break;
    case SYNC_NCDESTROY:
        /* WM_NCDESTROY is the last chance for the owner to remove properties.
         * Leftovers may not survive a recycled native slot. */
        for (u32 i = 0; i < PROP_CAP; ++i)
            if (u.properties[i].hwnd == w->hwnd) u.properties[i] = (property){0};
        *w = (window){0};
        return true;
    case SYNC_UPDATE:
        w->updating = false;
        return true;
    default: return false;
    }
    return next.sync && kwu_arm(vm, r, &next);
}

typedef struct { u64 hwnd; u32 lo, hi; } filter;
static bool matches(filter f, u64 hwnd, u32 msg) {
    if (msg == WM_QUIT) return true;
    if (f.hwnd == UINT64_MAX ? hwnd != 0 : (f.hwnd && f.hwnd != hwnd)) return false;
    return (!f.lo && !f.hi) || (msg >= f.lo && msg <= f.hi);
}
/* QS_SENDMESSAGE is for a message sent by another thread. This profile
 * has none: SendMessageW calls the same-thread WNDPROC synchronously.
 * The queue stores input categories separately from its guest MSGs. A
 * status query never dispatches anything or advances a due timer. */
static bool can_paint(const window *w) {
    return w->visible && !w->updating && !w->paint_dc && !empty(w->dirty);
}
static u32 queue_status(u32 mask, u32 mark_seen) {
    u32 current = 0, changed = 0;
    for (u32 i = 0; i < u.count; ++i) {
        queued *q = &u.queue[i];
        current |= q->category;
        changed |= q->changed;
        q->changed &= ~mark_seen;
    }
    if (u.quit) {
        current |= QS_POSTED;
        changed |= u.quit_changed;
        u.quit_changed &= ~mark_seen;
    }
    for (u32 i = 0; i < KWG_WINDOWS; ++i) {
        window *w = &u.windows[i];
        if (w->close_pending) {
            current |= QS_POSTED;
            changed |= w->close_changed;
            w->close_changed &= ~mark_seen;
        }
        if (can_paint(w)) {
            current |= QS_PAINT;
            if (w->paint_new) changed |= QS_PAINT;
            if (mark_seen & QS_PAINT) w->paint_new = false;
        }
    }
    u64 now = time_ms();
    for (u32 i = 0; i < TIMER_CAP; ++i) {
        timer *t = &u.timers[i];
        if (!t->interval || now < t->due) continue;
        current |= QS_TIMER;
        if (!t->seen) changed |= QS_TIMER;
        if (mark_seen & QS_TIMER) t->seen = true;
    }
    return ((current & mask) << 16) | (changed & mask);
}
static u32 inspected(filter f) {
    if (!f.lo && !f.hi) return QS_VALID;
    /* A filtered peek can leave input from unrelated groups unobserved. */
    u32 groups = QS_POST;
    if (f.lo <= 0x105 && f.hi >= WM_KEYDOWN) groups |= QS_KEY;
    if (f.lo <= WM_MOUSEMOVE && f.hi >= WM_MOUSEMOVE) groups |= QS_MOUSEMOVE;
    if (f.lo <= WM_MOUSELAST && f.hi > WM_MOUSEMOVE) groups |= QS_MOUSEBUTTON;
    if (f.lo <= WM_TIMER && f.hi >= WM_TIMER) groups |= QS_TIMER;
    if (f.lo <= WM_PAINT && f.hi >= WM_PAINT) groups |= QS_PAINT;
    return groups;
}
static bool wait_queue(kwu_result *out, u32 op, const u64 *a) {
    bool ex = op == KWU_MsgWaitForMultipleObjectsEx;
    u32 count = (u32)a[0], ms = (u32)a[ex ? 2 : 3], mask = (u32)a[ex ? 3 : 4];
    u32 flags = ex ? (u32)a[4] : ((u32)a[2] ? MWMO_WAITALL : 0);
    /* There is exactly one waitable input queue. Do not silently accept
     * unrelated handles, APC completion, or unsupported flag bits. */
    out->value = UINT32_MAX;
    bool retry = u.waiting;
    u.waiting = false;
    if (count > 63 || (mask & ~QS_VALID) ||
        (flags & ~(MWMO_WAITALL | MWMO_ALERTABLE | MWMO_INPUTAVAILABLE)))
        return err(out, ERROR_INVALID_PARAMETER);
    if (count || (flags & MWMO_ALERTABLE)) return err(out, ERROR_NOT_SUPPORTED);

    /* A blocked service is retried by the outer IRQ-aware trap loop with
     * the same immutable arguments. Never reset a finite timeout on retry. */
    if (!retry) u.wait_started = time_ms();
    kwg_poll();
    u32 status = queue_status(mask, 0);
    if (flags & MWMO_INPUTAVAILABLE ? (status >> 16) : (status & 0xffff))
        return ret(out, 0); /* WAIT_OBJECT_0 + nCount */
    if (ms != UINT32_MAX && time_ms() - u.wait_started >= ms)
        return ret(out, WAIT_TIMEOUT);
    u.waiting = true;
    out->wait = true;
    return ret(out, 0);
}

static bool next_message(filter f, bool remove, message *m) {
    /* Control messages cannot be lost to a full queue. Both close and paint
     * are coalesced per HWND. Paint remains dirty until BeginPaint/validation. */
    for (u32 i = 0; i < KWG_WINDOWS; i++) {
        window *w = &u.windows[i];
        if (w->close_pending && matches(f, w->hwnd, WM_CLOSE)) {
            *m = make_msg(w->hwnd, WM_CLOSE, 0, 0);
            if (remove) w->close_pending = false;
            return true;
        }
    }
    for (u32 i = 0; i < u.count; i++) {
        if (!matches(f, u.queue[i].body.hwnd, u.queue[i].body.msg)) continue;
        *m = u.queue[i].body;
        if (remove) remove_at(i);
        return true;
    }
    if (u.quit) {
        *m = make_msg(0, WM_QUIT, u.quit_code, 0);
        if (remove) u.quit = false;
        return true;
    }
    for (u32 i = 0; i < KWG_WINDOWS; i++) {
        window *w = &u.windows[i];
        if (can_paint(w) && matches(f, w->hwnd, WM_PAINT)) {
            *m = make_msg(w->hwnd, WM_PAINT, 0, 0);
            return true;
        }
    }
    u64 now = time_ms();
    for (u32 i = 0; i < TIMER_CAP; i++) {
        timer *t = &u.timers[i];
        if (t->interval && now >= t->due && matches(f, t->hwnd, WM_TIMER)) {
            *m = make_msg(t->hwnd, WM_TIMER, t->id, t->proc);
            if (remove) { t->due = now + t->interval; t->seen = false; }
            return true;
        }
    }
    return false;
}
static bool get_message(kwu_result *out, const u64 *a, bool peek) {
    filter f = {a[1], (u32)a[2], (u32)a[3]};
    out->value = peek ? 0 : UINT32_MAX;
    if ((f.lo | f.hi) > UINT16_MAX || f.lo > f.hi)
        return err(out, ERROR_INVALID_PARAMETER);
    if (f.hwnd && f.hwnd != UINT64_MAX && !lookup(f.hwnd))
        return err(out, ERROR_INVALID_WINDOW_HANDLE);
    if (!writable(a[0], sizeof(message))) return err(out, ERROR_NOACCESS);
    kwg_poll();
    message m;
    /* A filtered check marks QS_POSTMESSAGE observed without clearing
     * QS_ALLPOSTMESSAGE. A fresh event may still match the filter later. */
    (void)queue_status(QS_VALID, inspected(f));
    if (!next_message(f, !peek || (a[4] & 1), &m)) {
        out->wait = !peek;
        return ret(out, 0);
    }
    if (!write_at(a[0], &m, sizeof m)) return err(out, ERROR_NOACCESS);
    if (!peek || (a[4] & 1)) key_event(u.key_state, &m, false);
    u.last_time = m.time;
    u.pos = (u16)m.x | ((u32)(u16)m.y << 16);
    return ret(out, peek || m.msg != WM_QUIT);
}

static bool invoke(kwu_result *out, u64 proc, u64 hwnd, u32 msg, u64 wp, u64 lp) {
    if (!callable(proc)) return err(out, ERROR_INVALID_ADDRESS);
    out->proc = proc;
    out->hwnd = hwnd;
    out->msg = msg;
    out->wp = wp;
    out->lp = lp;
    u.counters.dispatched++;
    return true;
}
static bool dispatch(kwu_result *out, const message *m, bool posted) {
    if (m->msg == WM_QUIT) return ret(out, 0);
    if (posted && m->msg == WM_TIMER && m->lp)
        return invoke(out, m->lp, m->hwnd, WM_TIMER, m->wp, (u32)time_ms());
    if (!m->hwnd && posted) return ret(out, 0);
    window *w = live(m->hwnd);
    if (!w) return err(out, ERROR_INVALID_WINDOW_HANDLE);
    return invoke(out, w->proc, w->hwnd, m->msg, m->wp, m->lp);
}

static bool timer_op(kwu_result *out, const u64 *a, bool kill) {
    if (a[0] && !live(a[0])) return err(out, ERROR_INVALID_WINDOW_HANDLE);
    timer *slot = NULL;
    for (u32 i = 0; i < TIMER_CAP; i++) {
        timer *t = &u.timers[i];
        if (t->interval && t->hwnd == a[0] && t->id == a[1]) {
            if (kill) { *t = (timer){0}; return ret(out, 1); }
            slot = t;
            break;
        }
        if (!t->interval && !slot) slot = t;
    }
    if (kill) return ret(out, 0);
    if (!slot) return err(out, ERROR_NOT_ENOUGH_QUOTA);
    if (a[3] && !callable(a[3])) return err(out, ERROR_INVALID_ADDRESS);
    u64 id = !a[0] && !slot->interval ? ++u.next_timer : a[1];
    u32 delay = CLAMP((u32)a[2], 10u, (u32)INT32_MAX);
    *slot = (timer){ .hwnd = a[0], .id = id, .proc = a[3],
                     .due = time_ms() + delay, .interval = delay };
    return ret(out, id ? id : 1);
}
static bool title(kwu_result *out, window *w, u64 addr) {
    u16 name[TITLE_LEN] = {0};
    if (addr && !string_at(name, TITLE_LEN, addr)) return err(out, ERROR_NOACCESS);
    if (!w->message_only && !kwg_title(w->hwnd, name)) return err(out, ERROR_INVALID_WINDOW_HANDLE);
    memcpy(w->title, name, sizeof name);
    return ret(out, 1);
}
static bool default_proc(kwu_result *out, window *w, const u64 *a) {
    switch ((u32)a[1]) {
    case WM_NCCREATE: return ret(out, 1);
    case WM_PAINT: validate_all(w); break;
    case WM_CLOSE: return destroy_window(out, w, true, 0);
    case WM_GETTEXT: return copy_text(out, w->title, a[3], (i32)a[2]);
    case WM_GETTEXTLENGTH: return ret(out, length(w->title));
    case WM_SETTEXT: return title(out, w, a[3]);
    default: break;
    }
    return ret(out, 0);
}
static bool window_long(kwu_result *out, window *w, const u64 *a, bool set, bool wide) {
    i32 index = (i32)a[1];
    u64 value = wide ? a[2] : (u32)a[2], previous = 0;
    u32 width = wide ? 8 : 4;
    switch (index) {
    case -4: /* GWLP_WNDPROC */
        if (!wide) return err(out, ERROR_INVALID_INDEX);
        previous = w->proc;
        if (set) {
            if (!callable(value)) return err(out, ERROR_INVALID_ADDRESS);
            w->proc = value;
        }
        break;
    case -6:
        if (set) return err(out, ERROR_NOT_SUPPORTED);
        previous = w->cls->instance;
        break;
    case -8:
        if (set) return err(out, ERROR_NOT_SUPPORTED);
        previous = w->message_only ? MESSAGE_PARENT : 0;
        break;
    case -12: previous = w->id; if (set) w->id = value; break;
    case -16:
    case -20:
        if (set) return err(out, ERROR_NOT_SUPPORTED);
        previous = index == -16 ? w->style : w->exstyle;
        break;
    case -21: previous = w->userdata; if (set) w->userdata = value; break;
    default:
        if (index < 0 || (u32)index + width > w->cls->extra)
            return err(out, ERROR_INVALID_INDEX);
        memcpy(&previous, w->extra + index, width);
        if (set) memcpy(w->extra + index, &value, width);
        break;
    }
    return ret(out, wide ? previous : (u32)previous);
}
static bool begin_paint(kwu_result *out, window *w, u64 destination) {
    if (w->paint_dc) return err(out, ERROR_INVALID_HANDLE);
    if (!writable(destination, sizeof(paint_info))) return err(out, ERROR_NOACCESS);
    u64 dc = kwg_begin(w->hwnd);
    if (!dc) return err(out, ERROR_NOT_ENOUGH_QUOTA);
    if (!kwg_clip(w->hwnd, dc, w->dirty.left, w->dirty.top, w->dirty.right, w->dirty.bottom)) {
        (void)kwg_end(w->hwnd, dc);
        return err(out, ERROR_INVALID_HANDLE);
    }
    paint_info p = { .dc = dc, .erase = w->erase, .update = w->dirty };
    if (!write_at(destination, &p, sizeof p)) {
        (void)kwg_end(w->hwnd, dc);
        return err(out, ERROR_NOACCESS);
    }
    w->paint_dc = dc;
    validate_all(w);
    return ret(out, dc);
}
static bool end_paint(kwu_result *out, window *w, u64 src) {
    paint_info p;
    if (!read_at(&p, src, sizeof p)) return err(out, ERROR_NOACCESS);
    if (!p.dc || w->paint_dc != p.dc || !kwg_end(w->hwnd, p.dc))
        return err(out, ERROR_INVALID_HANDLE);
    w->paint_dc = 0;
    u.counters.painted++;
    return ret(out, 1);
}
static bool update_rect(kwu_result *out, window *w, u32 op, const u64 *a) {
    if (op == KWU_GetUpdateRect) {
        if (a[1] && !write_at(a[1], &w->dirty, sizeof w->dirty))
            return err(out, ERROR_NOACCESS);
        return ret(out, !empty(w->dirty));
    }
    rectangle r = client(w->hwnd);
    if (a[1] && !read_at(&r, a[1], sizeof r)) return err(out, ERROR_NOACCESS);
    if (op == KWU_InvalidateRect) invalidate(w, r, (u32)a[2] != 0);
    else if (!a[1] || (r.left <= w->dirty.left && r.top <= w->dirty.top &&
                      r.right >= w->dirty.right && r.bottom >= w->dirty.bottom))
        validate_all(w); /* keep a conservative bounding box for partial validation */
    return ret(out, 1);
}

#ifdef KWG_GEOMETRY_API
static bool origin(u64 hwnd, point *p) {
    if (hwnd && hwnd != DESKTOP && !live(hwnd)) return false;
    return kwg_client_origin(hwnd == DESKTOP ? 0 : hwnd, &p->x, &p->y);
}
static bool transform(kwu_result *out, u64 from, u64 to, u64 address, u32 count, bool delta) {
    point p[64], a, b;
    if (!count || count > 64) return err(out, ERROR_INVALID_PARAMETER);
    if (!origin(from, &a) || !origin(to, &b)) return err(out, ERROR_INVALID_WINDOW_HANDLE);
    if (!read_at(p, address, count * sizeof(point))) return err(out, ERROR_NOACCESS);
    i64 dx = (i64)a.x - b.x, dy = (i64)a.y - b.y;
    for (u32 i = 0; i < count; i++) {
        i64 x = (i64)p[i].x + dx, y = (i64)p[i].y + dy;
        if (x > INT32_MAX || x < INT32_MIN || y > INT32_MAX || y < INT32_MIN)
            return err(out, ERROR_INVALID_PARAMETER);
        p[i].x = (i32)x; p[i].y = (i32)y;
    }
    if (!write_at(address, p, count * sizeof(point))) return err(out, ERROR_NOACCESS);
    return ret(out, delta ? ((u16)dx | ((u32)(u16)dy << 16)) : 1);
}
#endif

/* Win64 passes POINT by value in one register. Coordinates are signed, the
 * right and bottom edges are exclusive, and a reversed RECT is empty. */
static bool contains(rectangle r, u64 packed) {
    i32 x = (i32)packed, y = (i32)(packed >> 32);
    return x >= r.left && x < r.right && y >= r.top && y < r.bottom;
}
static rectangle intersection(rectangle a, rectangle b) {
    rectangle r = {MAX(a.left,b.left), MAX(a.top,b.top),
                   MIN(a.right,b.right), MIN(a.bottom,b.bottom)};
    return empty(r) ? (rectangle){0} : r;
}
static rectangle bounds(rectangle a, rectangle b) {
    if (empty(a)) return empty(b) ? (rectangle){0} : b;
    if (empty(b)) return a;
    return (rectangle){MIN(a.left,b.left), MIN(a.top,b.top),
                       MAX(a.right,b.right), MAX(a.bottom,b.bottom)};
}
static bool rect_call(kwu_result *out, u32 op, const u64 *a) {
    rectangle r = {0}, b = {0};
    bool success = true;
    /* Read all sources before writing, even if the caller aliases inputs. */
    switch (op) {
    case KWU_SetRect:
        r = (rectangle){(i32)a[1],(i32)a[2],(i32)a[3],(i32)a[4]};
        break;
    case KWU_SetRectEmpty: break;
    case KWU_CopyRect:
        if (!read_at(&r, a[1], sizeof r)) return err(out, ERROR_NOACCESS);
        break;
    case KWU_IntersectRect: case KWU_UnionRect:
        if (!read_at(&r, a[1], sizeof r) || !read_at(&b, a[2], sizeof b))
            return err(out, ERROR_NOACCESS);
        r = op == KWU_IntersectRect ? intersection(r,b) : bounds(r,b);
        success = !empty(r);
        break;
    case KWU_IsRectEmpty: case KWU_PtInRect: case KWU_EqualRect:
    case KWU_OffsetRect: case KWU_InflateRect: {
        if (!read_at(&r, a[0], sizeof r)) return err(out, ERROR_NOACCESS);
        if (op == KWU_IsRectEmpty) return ret(out, empty(r));
        if (op == KWU_PtInRect) return ret(out, contains(r,a[1]));
        if (op == KWU_EqualRect) {
            if (!read_at(&b, a[1], sizeof b)) return err(out, ERROR_NOACCESS);
            return ret(out, r.left == b.left && r.top == b.top &&
                            r.right == b.right && r.bottom == b.bottom);
        }
        /* LONG arithmetic wraps modulo 2^32, never signed C overflow. */
        u32 dx = (u32)a[1], dy = (u32)a[2];
        r.left = (i32)((u32)r.left + (op == KWU_OffsetRect ? dx : 0u - dx));
        r.top = (i32)((u32)r.top + (op == KWU_OffsetRect ? dy : 0u - dy));
        r.right = (i32)((u32)r.right + dx);
        r.bottom = (i32)((u32)r.bottom + dy);
        break;
    }
    default: return false;
    }
    if (!write_at(a[0], &r, sizeof r)) return err(out, ERROR_NOACCESS);
    return ret(out, success);
}

static bool name_call(kwu_result *out, u32 op, const u64 *a) {
    bool registering = op == KWU_RegisterWindowMessageW;
    u64 address = registering ? a[0] : a[1];
    if (!registering && !(op == KWU_SetPropW ? live(a[0]) : lookup(a[0])))
        return err(out, ERROR_INVALID_WINDOW_HANDLE);
    if (!address) return err(out, ERROR_INVALID_PARAMETER);
    /* Global atoms and cross-process lookups don't exist in this profile. */
    if (!registering && address <= 0xffff) return err(out, ERROR_NOT_SUPPORTED);
    u16 key[KEY_LEN] = {0};
    if (!string_at(key, KEY_LEN, address)) return err(out, ERROR_NOACCESS);
    if (!key[0]) return err(out, ERROR_INVALID_PARAMETER);
    if (registering) {
        for (u32 i = 0; i < REGISTERED_CAP; ++i) {
            if (!u.registered[i][0]) memcpy(u.registered[i], key, sizeof key);
            if (equal(key, u.registered[i])) return ret(out, 0xc000 + i);
        }
        return err(out, ERROR_NOT_ENOUGH_QUOTA);
    }
    property *free = NULL;
    for (u32 i = 0; i < PROP_CAP; ++i) {
        property *p = &u.properties[i];
        if (!p->hwnd && !free) free = p;
        if (p->hwnd != a[0] || !equal(key,p->key)) continue;
        u64 value = p->value;
        if (op == KWU_SetPropW) { p->value = a[2]; return ret(out, 1); }
        if (op == KWU_RemovePropW) *p = (property){0};
        return ret(out, value);
    }
    if (op != KWU_SetPropW) return ret(out, 0);
    if (!free) return err(out, ERROR_NOT_ENOUGH_QUOTA);
    free->hwnd = a[0];
    free->value = a[2];
    memcpy(free->key, key, sizeof key);
    return ret(out, 1);
}

static u32 system_metric(const kwu_display *d, u32 index) {
    /* Only metrics we can derive from the active native desktop. Unsupported
     * metrics (remote session, touchscreen, etc.) have no positive value. */
    switch (index) {
    case 0: case 78: return d->width;       /* CXSCREEN, CXVIRTUALSCREEN */
    case 1: case 79: return d->height;
    case 4: return d->caption;
    case 5: case 6: case 7: case 8: case 32: case 33: return d->border;
    case 13: return d->cursor_w;
    case 14: return d->cursor_h;
    case 16: return MAX(0,d->work_w - 2*d->border);
    case 17: return MAX(0,d->work_h - 2*d->border - d->caption);
    case 19: case 75: return 1;              /* mouse, wheel */
    case 23: return d->swap_mouse;
    case 28: case 34: return 80 + 2*d->border;
    case 29: case 35: return 40 + 2*d->border + d->caption;
    case 36: case 37: return 11;             /* native WM uses abs(delta) < 6 */
    case 43: return 3;
    case 61: return d->work_w;
    case 62: return d->work_h;
    case 80: case 81: return 1;              /* CMONITORS, SAMEDISPLAYFORMAT */
    default: return 0;
    }
}
static const char display_name[] = "\\\\.\\DISPLAY1";
/* Exactly one native framebuffer, one adapter and one current mode. Report
 * only fields actually known; no emulated registry, refresh rate, PnP ID or
 * display-mode setter. DEVMODEW fields omitted below are zero reserved bytes. */
typedef struct {
    u32 cb;
    u16 name[32], description[128];
    u32 flags;
    u16 id[128], key[128];
} device_info;
typedef struct {
    u16 name[32], spec, driver, size, extra;
    u32 fields;
    point position;
    u8 reserved0[84];
    u32 bits_per_pixel, width, height;
    u8 reserved1[40];
} device_mode;
_Static_assert(sizeof(device_info) == 840 && offsetof(device_info, flags) == 324,
               "Win64 DISPLAY_DEVICEW");
_Static_assert(sizeof(device_mode) == 220 && offsetof(device_mode, size) == 68 &&
               offsetof(device_mode, position) == 76 && offsetof(device_mode, width) == 172,
               "Win64 DEVMODEW");
static void wide_ascii(u16 *to, u32 capacity, const char *from) {
    u32 i = 0;
    while (i + 1 < capacity && from[i]) { to[i] = (u8)from[i]; i++; }
    to[i] = 0;
}
static bool enum_device(kwu_result *out, u32 op, const u64 *a, const kwu_display *d) {
    u16 adapter[32], name[32];
    wide_ascii(adapter, 32, display_name);
    if (a[0]) {
        if (!string_at(name, 32, a[0])) return err(out, ERROR_NOACCESS);
        if (!equal(name,adapter)) return ret(out, 0);
    }
    if (op == KWU_EnumDisplayDevicesW) {
        if ((u32)a[1]) return ret(out, 0);
        if ((u32)a[3]) return err(out, ERROR_NOT_SUPPORTED);
        u32 size;
        if (!read_at(&size, a[2], sizeof size)) return err(out, ERROR_NOACCESS);
        if (size != sizeof(device_info)) return err(out, ERROR_INVALID_PARAMETER);
        device_info info = {.cb = sizeof info, .flags = a[0] ? 3 : 5};
        wide_ascii(info.name, 32, a[0] ? "\\\\.\\DISPLAY1\\Monitor0" : display_name);
        wide_ascii(info.description, 128, a[0] ? "KamenOS desktop" : "KamenOS framebuffer");
        if (!write_at(a[2], &info, sizeof info)) return err(out, ERROR_NOACCESS);
    } else {
        /* Index zero and ENUM_CURRENT_SETTINGS select the same physical mode. */
        if ((u32)a[1] && (u32)a[1] != UINT32_MAX) return ret(out, 0);
        if (op == KWU_EnumDisplaySettingsExW && (u32)a[3]) return err(out, ERROR_NOT_SUPPORTED);
        device_mode mode;
        if (!read_at(&mode, a[2], sizeof mode)) return err(out, ERROR_NOACCESS);
        if (mode.size != sizeof mode) return err(out, ERROR_INVALID_PARAMETER);
        mode = (device_mode){
            .spec = 0x401, .size = sizeof mode,
            .fields = 0x001c0020, /* POSITION | BITSPERPEL | PELSWIDTH | PELSHEIGHT */
            .bits_per_pixel = 32, .width = d->width, .height = d->height
        };
        wide_ascii(mode.name, 32, display_name);
        if (!write_at(a[2], &mode, sizeof mode)) return err(out, ERROR_NOACCESS);
    }
    return ret(out, 1);
}
static bool display_call(kwu_result *out, u32 op, const u64 *a) {
    kwu_display d;
    kwu_read_display(&d);
    rectangle desktop = {0, 0, d.width, d.height};
    rectangle work = {d.work_x, d.work_y, d.work_x+d.work_w, d.work_y+d.work_h};
    switch (op) {
    case KWU_EnumDisplayDevicesW: case KWU_EnumDisplaySettingsW: case KWU_EnumDisplaySettingsExW:
        return enum_device(out, op, a, &d);
    case KWU_GetSystemMetrics: return ret(out, system_metric(&d, (u32)a[0]));
    case KWU_GetDoubleClickTime: return ret(out, d.double_click_ms);
    case KWU_SystemParametersInfoW: case KWU_SystemParametersInfoA:
        if ((u32)a[0] != 0x30) return err(out, ERROR_NOT_SUPPORTED); /* SPI_GETWORKAREA */
        if (!write_at(a[2], &work, sizeof work)) return err(out, ERROR_NOACCESS);
        return ret(out, 1);
    case KWU_MonitorFromPoint: case KWU_MonitorFromRect: case KWU_MonitorFromWindow: {
        u32 flags = (u32)a[1];
        if (flags > 2) return err(out, ERROR_INVALID_PARAMETER);
        bool hit;
        if (op == KWU_MonitorFromPoint) hit = contains(desktop,a[0]);
        else {
            rectangle r = {0};
            if (op == KWU_MonitorFromRect) {
                if (!read_at(&r, a[0], sizeof r)) return err(out, ERROR_NOACCESS);
            } else {
                if (!live(a[0]) && a[0] != DESKTOP) return err(out, ERROR_INVALID_WINDOW_HANDLE);
#ifdef KWG_GEOMETRY_API
                if (!kwg_outer(a[0] == DESKTOP ? 0 : a[0], &r.left, &r.top,
                               &r.right, &r.bottom)) return err(out, ERROR_INVALID_WINDOW_HANDLE);
#else
                return err(out, ERROR_NOT_SUPPORTED);
#endif
            }
            hit = !empty(intersection(desktop,r));
        }
        return ret(out, hit || flags ? MONITOR : 0);
    }
    case KWU_GetMonitorInfoW: case KWU_GetMonitorInfoA: {
        if (a[0] != MONITOR) return err(out, ERROR_INVALID_MONITOR_HANDLE);
        u32 size = 0;
        if (!read_at(&size, a[1], sizeof size)) return err(out, ERROR_NOACCESS);
        bool wide = op == KWU_GetMonitorInfoW;
        if (size != 40 && size != (wide ? 104 : 72)) return err(out, ERROR_INVALID_PARAMETER);
        monitor_info m = {.size = size, .monitor = desktop, .work = work, .flags = 1};
        if (wide) {
            for (u32 i = 0; i < sizeof display_name; ++i) m.device.wide[i] = display_name[i];
        } else memcpy(m.device.narrow, display_name, sizeof display_name);
        if (!write_at(a[1], &m, size)) return err(out, ERROR_NOACCESS);
        return ret(out, 1);
    }
    case KWU_EnumDisplayMonitors: {
        /* No screen DC is exposed to guests. Only the screen-space,
         * HDC == NULL variant can be represented faithfully here. */
        if (a[0]) return err(out, ERROR_NOT_SUPPORTED);
        if (!callable(a[2])) return err(out, ERROR_INVALID_ADDRESS);
        if (a[1]) {
            rectangle clip;
            if (!read_at(&clip, a[1], sizeof clip)) return err(out, ERROR_NOACCESS);
            /* With NULL HDC, the clip selects displays; the callback sees
             * the full monitor rectangle in virtual screen coordinates. */
            if (empty(intersection(desktop,clip))) return ret(out, 1);
        }
        if (empty(desktop)) return ret(out, 1);
        if (u.depth >= FRAME_CAP) return err(out, ERROR_NOT_ENOUGH_QUOTA);
        u64 target = KWU_DISPLAY_VA + u.depth * sizeof(rectangle);
        if (!write_at(target, &desktop, sizeof desktop)) return err(out, ERROR_NOACCESS);
        if (!invoke(out, a[2], MONITOR, 0, target, a[3]) || !out->proc) return false;
        out->sync = SYNC_MONITOR;
        return true;
    }
    default: return false;
    }
}

bool kwu_call(kwin_vm *vm, u32 op, const u64 a[12], kwu_result *out) {
    if (!out) return false;
    *out = (kwu_result){0};
    if (!vm || vm != u.vm || !a || op < KWU_BASE || op >= KWU_END) return false;
    if (op == KWU_MsgWaitForMultipleObjects || op == KWU_MsgWaitForMultipleObjectsEx)
        return wait_queue(out, op, a);
    u.waiting = false;
    if (op >= KWU_SetRect && op <= KWU_EqualRect) return rect_call(out, op, a);
    if (op >= KWU_SetPropW && op <= KWU_RegisterWindowMessageW) return name_call(out, op, a);
    if (op >= KWU_GetSystemMetrics && op <= KWU_EnumDisplaySettingsExW) return display_call(out, op, a);
    window *w = live(a[0]);
    switch (op) {
    case KWU_RegisterClassW:
    case KWU_RegisterClassExW:
        return register_class(out, a[0], op == KWU_RegisterClassExW);
    case KWU_UnregisterClassW: return unregister_class(out, a[0], a[1]);
    case KWU_GetClassInfoW: return class_info(out,a);
    case KWU_GetClassLongPtrW: case KWU_GetClassWord:
        return class_attribute(out,a,op==KWU_GetClassWord);
    case KWU_CreateWindowExW: return create_window(out, a);
    case KWU_GetMessageW:
    case KWU_PeekMessageW: return get_message(out, a, op == KWU_PeekMessageW);
    case KWU_WaitMessage:
        kwg_poll();
        out->wait = !(queue_status(QS_VALID, 0) & 0xffff);
        return ret(out, !out->wait);
    case KWU_GetQueueStatus:
        if ((u32)a[0] & ~QS_VALID) return err(out, ERROR_INVALID_PARAMETER);
        kwg_poll();
        return ret(out, queue_status((u32)a[0], (u32)a[0]));
    case KWU_GetInputState:
        kwg_poll();
        return ret(out, (queue_status(QS_KEY | QS_MOUSEBUTTON, 0) >> 16) != 0);
    case KWU_GetKeyState: case KWU_GetAsyncKeyState: {
        u32 vk = (u32)a[0];
        if (vk > 255) return ret(out, 0);
        if (op == KWU_GetAsyncKeyState) {
            kwg_poll();
            u32 value = ((u32)(u.physical[vk] & 0x80) << 8) | u.pressed[vk];
            u.pressed[vk] = 0;
            return ret(out, value);
        }
        return ret(out, ((u32)(u.key_state[vk] & 0x80) << 8) | (u.key_state[vk] & 1));
    }
    case KWU_GetKeyboardState:
        if (!write_at(a[0], u.key_state, sizeof u.key_state)) return err(out, ERROR_NOACCESS);
        return ret(out, 1);
#ifdef KWG_GEOMETRY_API
    case KWU_GetCursorPos: {
        point p = {0};
        kwg_cursor(&p.x, &p.y);
        if (!write_at(a[0], &p, sizeof p)) return err(out, ERROR_NOACCESS);
        return ret(out, 1);
    }
    case KWU_SetFocus: case KWU_SetActiveWindow: case KWU_SetForegroundWindow: {
        u64 previous = u.focus;
        if (!w || !w->visible || !kwg_focus(w->hwnd)) return err(out, ERROR_INVALID_WINDOW_HANDLE);
        u.focus = w->hwnd;
        return ret(out, op == KWU_SetForegroundWindow ? 1 : previous);
    }
    case KWU_ScreenToClient: case KWU_ClientToScreen:
        if (!a[0]) return err(out, ERROR_INVALID_WINDOW_HANDLE);
        return transform(out, op == KWU_ClientToScreen ? a[0] : 0,
                         op == KWU_ClientToScreen ? 0 : a[0], a[1], 1, false);
    case KWU_MapWindowPoints:
        return transform(out, a[0], a[1], a[2], (u32)a[3], true);
    case KWU_GetWindowRect: {
        rectangle b = {0};
        if ((!w && a[0] != DESKTOP) || !kwg_outer(w ? w->hwnd : 0,
                &b.left, &b.top, &b.right, &b.bottom)) return err(out, ERROR_INVALID_WINDOW_HANDLE);
        if (!write_at(a[1], &b, sizeof b)) return err(out, ERROR_NOACCESS);
        return ret(out, 1);
    }
#endif
    case KWU_GetMessageTime: return ret(out, u.last_time);
    case KWU_GetMessagePos: return ret(out, u.pos);
    case KWU_GetDesktopWindow: return ret(out, DESKTOP);
    case KWU_GetFocus: case KWU_GetActiveWindow: case KWU_GetForegroundWindow:
        return ret(out, u.focus);
    case KWU_GetClientRect: {
        if (!w && a[0] != DESKTOP) return err(out, ERROR_INVALID_WINDOW_HANDLE);
        rectangle r = client(a[0]);
        if (!write_at(a[1], &r, sizeof r)) return err(out, ERROR_NOACCESS);
        return ret(out, 1);
    }
    case KWU_IsWindow: case KWU_IsWindowUnicode: return ret(out, lookup(a[0]) || a[0] == DESKTOP);
    case KWU_IsWindowVisible: return ret(out, (w && w->visible) || a[0] == DESKTOP);
    case KWU_PostQuitMessage:
        u.quit_code = (u32)a[0]; u.quit = true; u.quit_changed = QS_POSTED; return ret(out, 0);
    case KWU_PostMessageW: {
        if (a[0] && !w) return err(out, ERROR_INVALID_WINDOW_HANDLE);
        if ((u32)a[1] == WM_QUIT) {
            u.quit_code = (u32)a[2]; u.quit = true; u.quit_changed = QS_POSTED; return ret(out, 1);
        }
        if (!enqueue(make_msg(a[0], (u32)a[1], a[2], a[3]), false))
            return err(out, ERROR_NOT_ENOUGH_QUOTA);
        return ret(out, 1);
    }
    case KWU_SetTimer: case KWU_KillTimer: return timer_op(out, a, op == KWU_KillTimer);
    case KWU_CallWindowProcW: return invoke(out, a[0], a[1], (u32)a[2], a[3], a[4]);
    case KWU_TranslateMessage:
    case KWU_DispatchMessageW: {
        message m;
        if (!read_at(&m, a[0], sizeof m)) return err(out, ERROR_NOACCESS);
        /* The native input backend translates the actual keyboard layout
         * once, and posts WM_CHAR itself. Do not duplicate it here. */
        if (op == KWU_TranslateMessage) return ret(out, m.msg == WM_KEYDOWN ||
            m.msg == WM_KEYUP || m.msg == 0x104 || m.msg == 0x105);
        return dispatch(out, &m, true);
    }
    case KWU_SendMessageW: {
        message m = make_msg(a[0], (u32)a[1], a[2], a[3]);
        return dispatch(out, &m, false);
    }
    case KWU_FindWindowW: case KWU_FindWindowExW:
        return find_window(out,a,op==KWU_FindWindowExW);
    default: break;
    }
    if (!w && (op == KWU_GetWindowLongPtrW || op == KWU_GetWindowLongW ||
               op == KWU_SetWindowLongPtrW || op == KWU_SetWindowLongW ||
               op == KWU_GetClassNameW)) w = lookup(a[0]);
    if (!w) {
        if (op == KWU_DefWindowProcW && ((u32)a[1] == WM_DESTROY ||
                                        (u32)a[1] == WM_NCDESTROY)) return ret(out, 0);
        return err(out, ERROR_INVALID_WINDOW_HANDLE);
    }
    if (w->message_only && (op==KWU_GetDC || op==KWU_ReleaseDC || op==KWU_BeginPaint ||
         op==KWU_EndPaint || op==KWU_MoveWindow)) return err(out,ERROR_NOT_SUPPORTED);
    switch (op) {
    case KWU_ShowWindow: {
        bool previous = w->visible;
        if (!show_window(w, (i32)a[1] != 0)) return err(out, ERROR_NOT_ENOUGH_MEMORY);
        return ret(out, previous);
    }
    case KWU_UpdateWindow:
        if (w->updating || w->paint_dc || empty(w->dirty)) return ret(out, 1);
        if (u.depth >= FRAME_CAP) return err(out, ERROR_NOT_ENOUGH_QUOTA);
        w->updating = true;
        return synchronous(out, w, SYNC_UPDATE, WM_PAINT, 0, 1);
    case KWU_DefWindowProcW: return default_proc(out, w, a);
    case KWU_DestroyWindow: return destroy_window(out, w, true, 1);
    case KWU_BeginPaint: return begin_paint(out, w, a[1]);
    case KWU_EndPaint: return end_paint(out, w, a[1]);
    case KWU_InvalidateRect: case KWU_ValidateRect: case KWU_GetUpdateRect:
        return update_rect(out, w, op, a);
    case KWU_GetDC: {
        u64 dc = kwg_begin(w->hwnd);
        if (!dc) return err(out, ERROR_NOT_ENOUGH_QUOTA);
        return ret(out, dc);
    }
    case KWU_ReleaseDC:
        if (!a[1] || w->paint_dc == a[1] || !kwg_end(w->hwnd, a[1]))
            return err(out, ERROR_INVALID_HANDLE);
        return ret(out, 1);
    case KWU_SetWindowTextW: return title(out, w, a[1]);
    case KWU_GetWindowTextW: return copy_text(out, w->title, a[1], (i32)a[2]);
    case KWU_GetClassNameW: return copy_text(out, w->cls->name, a[1], (i32)a[2]);
    case KWU_GetWindowTextLengthW: return ret(out, length(w->title));
    case KWU_GetWindowLongPtrW: case KWU_SetWindowLongPtrW:
    case KWU_GetWindowLongW: case KWU_SetWindowLongW:
        return window_long(out, w, a, op == KWU_SetWindowLongPtrW || op == KWU_SetWindowLongW,
                           op == KWU_SetWindowLongPtrW || op == KWU_GetWindowLongPtrW);
    case KWU_MoveWindow:
        if ((i32)a[3] <= 0 || (i32)a[4] <= 0 ||
            !kwg_move(w->hwnd, (i32)a[1], (i32)a[2], (i32)a[3], (i32)a[4]))
            return err(out, ERROR_INVALID_PARAMETER);
        if ((u32)a[5]) invalidate_all(w);
        return ret(out, 1);
    default: return false;
    }
}
