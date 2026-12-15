/* KamenOS native Win32 window host. A logical window keeps one retained,
 * private client surface. Kamen UI clears its immediate-mode frame before
 * each input/paint, so drawing straight into win_t.surf would lose the
 * application's pixels whenever the mouse moved across them.
 * Single CPU, synchronous process. All callbacks are kernel-only: queue
 * the event instead of jumping to an application WNDPROC from this stack. */
#include "win_gdi_private.h"

enum {
    M_SIZE=5, M_SETFOCUS=7, M_KILLFOCUS=8, M_CLOSE=16,
    M_KEYDOWN=0x100, M_CHAR=0x102, M_SYSKEYDOWN=0x104,
    M_MOVE=0x200, M_LEFTDOWN=0x201, M_RIGHTDOWN=0x204,
    M_MIDDLEDOWN=0x207, M_WHEEL=0x20a,
    MAX_W=1920, MAX_H=1080, MAX_PIXELS=8*1024*1024
};
typedef struct {
    u64 hwnd;
    win_t *native;
    surf_t *back;
    int x, y;
    char title[96];
    bool close_pending, size_pending, minimized, fixed;
} host_window;
static host_window windows[KWG_WINDOWS];
static kwg_post_fn queue;
static u64 focused;
static int pixel_count;
static bool polling;

static host_window *find(u64 id) {
    if (id) for (int i=0; i<KWG_WINDOWS; ++i) if (windows[i].hwnd==id) return &windows[i];
    return NULL;
}
static u32 pair(int x, int y) { return (u16)x | ((u32)(u16)y<<16); }

static void title_utf8(char *dst, const u16 *src) {
    int pos=0;
    for (int i=0; src && i<95 && src[i]; ++i) {
        u16 c=src[i];
        if (c>=0xd800 && c<0xdc00 && i<94 && src[i+1]>=0xdc00 && src[i+1]<0xe000) ++i;
        if (c>=0xd800 && c<0xe000) c='?';
        if (c<32 || c==127) c=' ';
        char tmp[4];
        int n=utf8_enc(tmp,c);
        if (pos+n>=96) break;
        memcpy(dst+pos,tmp,(size_t)n);
        pos+=n;
    }
    dst[pos]=0;
}

/* Signed guest coordinates are never passed unbounded to rect arithmetic.
 * Treat the requested width/height as client dimensions in this lab. */
static rect_t fit(int x, int y, int w, int h) {
    rect_t area=wm_workarea();
    int b=cfg.border_w, t=cfg.title_h;
    int max_w=MAX(80,MIN(MAX_W,area.w-2*b));
    int max_h=MAX(40,MIN(MAX_H,area.h-2*b-t));
    w=w==INT32_MIN ? MIN(640,max_w) : CLAMP(w,80,max_w);
    h=h==INT32_MIN ? MIN(400,max_h) : CLAMP(h,40,max_h);
    int left=area.x+b, top=area.y+b+t;
    int right=MAX(left,area.x+area.w-b-w), bottom=MAX(top,area.y+area.h-b-h);
    x=x==INT32_MIN ? (left+right)/2 : CLAMP(x,left,right);
    y=y==INT32_MIN ? (top+bottom)/2 : CLAMP(y,top,bottom);
    return R(x,y,w,h);
}

static surf_t *prepare(host_window *p,int w,int h) {
    int old=p->back ? p->back->w*p->back->h : 0;
    if (w<=0 || h<=0 || w>MAX_W || h>MAX_H || pixel_count-old>MAX_PIXELS-w*h) return NULL;
    surf_t *s=surf_new(w,h);
    if (!s) return NULL;
    gfx_fill(s,s->clip,0xffffff);
    if (p->back) gfx_blit(s,0,0,p->back,p->back->clip);
    return s;
}
static void replace(host_window *p,surf_t *s) {
    if (p->back) { pixel_count-=p->back->w*p->back->h; surf_free(p->back); }
    p->back=s;
    if (s) pixel_count+=s->w*s->h;
}
surf_t *kwg_backing(u64 hwnd) {
    host_window *p=find(hwnd);
    return p ? p->back : NULL;
}
void kwg_dirty(u64 hwnd) {
    host_window *p=find(hwnd);
    if (p && p->native && wm_valid(p->native)) p->native->redraw=true;
}
static void sync_focus(void) {
    if (!queue) return;
    win_t *w=wm_focus();
    u64 next=0;
    if (w && wm_valid(w)) for (int i=0;i<KWG_WINDOWS;++i)
        if (windows[i].native==w) { next=windows[i].hwnd; break; }
    if (focused==next) return;
    u64 old=focused;
    if (old && find(old) && !queue(old,M_KILLFOCUS,next,0)) return;
    focused=0;
    if (next && queue(next,M_SETFOCUS,old,0)) focused=next;
}
static void notify_size(host_window *p) {
    if (!queue || !p->size_pending) return;
    int code=p->minimized ? 1 : (p->native && p->native->maximized ? 2 : 0);
    if (queue(p->hwnd,M_SIZE,(u32)code,p->minimized?0:pair(p->back->w,p->back->h)))
        p->size_pending=false;
}
static void notify_close(host_window *p) {
    if (p->close_pending && queue && queue(p->hwnd,M_CLOSE,0,0)) p->close_pending=false;
}
static bool ask_close(win_t *w) {
    host_window *p=w->data;
    if (!p || p->native!=w || !queue) return true;
    p->close_pending=true;
    notify_close(p);
    return false; /* The WNDPROC can veto. Only DestroyWindow tears down. */
}
static void lost(win_t *w) {
    host_window *p=w->data;
    if (!p || p->native!=w) return;
    p->native=NULL;
    p->close_pending=true;
    notify_close(p);
}
static void detach(host_window *p) {
    win_t *w=p->native;
    if (!w) return;
    /* win_close defers destruction. Do not retain any pointer into a slot
     * that another client/window may reuse before the next wm_tick. */
    p->x=w->r.x; p->y=w->r.y;
    w->data=NULL; w->on_close=NULL; w->query_close=NULL; w->frame=NULL;
    p->native=NULL;
    win_close(w);
}

static u16 virtual_key(u16 c) {
    static const u16 special[]={0x26,0x28,0x25,0x27,0x24,0x23,0x21,0x22,0x2d,0x2e,
        0x70,0x71,0x72,0x73,0x74,0x75,0x76,0x77,0x78,0x79,0x7a,0x7b,
        0x10,0x11,0x12,0x5b,0x14,0x5d};
    if (c>=K_UP) return c-K_UP<ARRAY_LEN(special) ? special[c-K_UP] : 0;
    if (c>='a' && c<='z') return c-'a'+'A';
    if (c=='\n') return 13;
    if (c>127) return 0xe7; /* VK_PACKET: WM_CHAR carries the translated UTF-16. */
    const char *punct=";=,-./`[\\]'";
    const char *shift=":+<_>?~{|}\"";
    static const u16 vk[]={0xba,0xbb,0xbc,0xbd,0xbe,0xbf,0xc0,0xdb,0xdc,0xdd,0xde};
    for (int i=0;i<ARRAY_LEN(vk);++i) if (c==(u8)punct[i] || c==(u8)shift[i]) return vk[i];
    const char *digits=")!@#$%^&*(";
    for (int i=0;i<10;++i) if (c==(u8)digits[i]) return (u16)('0'+i);
    return c;
}
static void input(host_window *p,event_t e) {
    if (!queue) return;
    u32 buttons=(mouse_b&3) | ((mouse_b&4)?16u:0u) |
        ((kbd_mods&MOD_SHIFT)?4u:0u) | ((kbd_mods&MOD_CTRL)?8u:0u);
    u32 pos=pair(e.x,e.y);
    switch (e.type) {
    case EV_KEY: case EV_KEYUP: {
        u16 c=e.key, vk=virtual_key(c);
        if (!vk || wm_focus()!=p->native) break;
        bool alt=(e.mods&MOD_ALT)!=0;
        u32 message=alt?M_SYSKEYDOWN:M_KEYDOWN;
        u32 flags=alt?0x20000001:1;
        if (e.type==EV_KEYUP) {
            queue(p->hwnd,message+1,vk,flags|0xc0000000u);
            break;
        }
        if (!queue(p->hwnd,message,vk,flags)) break;
        if (c<K_UP && !alt && !(e.mods&MOD_SUPER)) {
            if (c=='\n') c=13;
            if (e.mods&MOD_CTRL) {
                if (vk>='A' && vk<='Z') c=vk-'A'+1;
                else if (vk==' ') c=0;
                else break;
            }
            queue(p->hwnd,M_CHAR,c,1);
        }
        break;
    }
    case EV_DOWN: case EV_UP: {
        u32 msg=e.btn==1 ? M_LEFTDOWN : (e.btn==2 ? M_RIGHTDOWN : M_MIDDLEDOWN);
        queue(p->hwnd,msg+(e.type==EV_UP),buttons,pos);
        break;
    }
    case EV_MOVE: queue(p->hwnd,M_MOVE,buttons,pos); break;
    case EV_WHEEL: {
        u32 delta=(u32)(u16)(CLAMP(e.wheel,-273,273)*120);
        queue(p->hwnd,M_WHEEL,buttons|(delta<<16),pair(mouse_x,mouse_y));
        break;
    }
    default: break;
    }
}
static void frame(win_t *w,ui_t *u) {
    host_window *p=w->data;
    if (!p || p->native!=w || !p->back) return;
    sync_focus();
    if (u->W!=p->back->w || u->H!=p->back->h) {
        surf_t *s=prepare(p,u->W,u->H);
        if (s) { replace(p,s); p->size_pending=true; }
        else win_set_rect(w,R(w->r.x,w->r.y,p->back->w,p->back->h));
    }
    notify_size(p);
    input(p,u->ev);
    u->used=true;
    gfx_blit(u->s,0,0,p->back,p->back->clip);
}

bool kwg_create(u64 hwnd,const u16 *title,i32 x,i32 y,i32 w,i32 h) {
    if (!queue || !hwnd || find(hwnd)) return false;
    rect_t r=fit(x,y,w,h);
    for (int i=0;i<KWG_WINDOWS;++i) if (!windows[i].hwnd) {
        host_window *p=&windows[i];
        surf_t *s=prepare(p,r.w,r.h);
        if (!s) return false;
        p->hwnd=hwnd; p->x=r.x; p->y=r.y;
        replace(p,s);
        title_utf8(p->title,title);
        return true;
    }
    return false;
}
bool kwg_show(u64 hwnd,bool visible) {
    host_window *p=find(hwnd);
    if (!p) return false;
    if (!visible) { detach(p); sync_focus(); return true; }
    if (p->native) {
        if (!wm_valid(p->native)) return false;
        wm_activate(p->native);
    } else {
        win_t *w=win_create(p->title,IC_WINDOW,p->back->w,p->back->h,frame,p);
        if (!w) return false;
        w->query_close=ask_close; w->on_close=lost;
        w->flags|=WF_KEYUP | (p->fixed ? WF_FIXED : 0);
        p->native=w; p->minimized=false;
        win_set_rect(w,fit(p->x,p->y,p->back->w,p->back->h));
        p->size_pending=true;
    }
    sync_focus();
    notify_size(p);
    return true;
}
void kwg_style(u64 hwnd,u32 style) {
    host_window *p=find(hwnd);
    if (!p) return;
    p->fixed=(style & 0x00040000u)==0; /* WS_THICKFRAME */
    if (p->native && wm_valid(p->native)) {
        if (p->fixed) {
            if (p->native->maximized) win_maximize(p->native,false);
            p->native->flags|=WF_FIXED;
        } else p->native->flags&=~(u32)WF_FIXED;
        wm_damage(win_outer(p->native));
    }
}
bool kwg_focus(u64 hwnd) {
    host_window *p=find(hwnd);
    if (!p || !p->native || !wm_valid(p->native)) return false;
    wm_activate(p->native);
    sync_focus();
    return wm_focus()==p->native;
}
bool kwg_client_origin(u64 hwnd,i32 *x,i32 *y) {
    host_window *p=find(hwnd);
    if (!x || !y || (hwnd && !p)) return false;
    *x=!p ? 0 : (p->native ? p->native->r.x : p->x);
    *y=!p ? 0 : (p->native ? p->native->r.y : p->y);
    return true;
}
void kwg_cursor(i32 *x,i32 *y) {
    if (x) *x=mouse_x;
    if (y) *y=mouse_y;
}
bool kwg_outer(u64 hwnd,i32 *l,i32 *t,i32 *r,i32 *b) {
    host_window *p=find(hwnd);
    if (!l || !t || !r || !b || (hwnd && !p)) return false;
    rect_t box=R(0,0,screen.w,screen.h);
    if (p && p->native) box=win_outer(p->native);
    else if (p) {
        int border=cfg.border_w,title=cfg.title_h;
        box=R(p->x-border,p->y-border-title,p->back->w+2*border,p->back->h+2*border+title);
    }
    *l=box.x; *t=box.y; *r=box.x+box.w; *b=box.y+box.h;
    return true;
}
bool kwg_move(u64 hwnd,i32 x,i32 y,i32 w,i32 h) {
    host_window *p=find(hwnd);
    if (!p || (p->native && !wm_valid(p->native))) return false;
    rect_t r=fit(x,y,w,h);
    bool resize=r.w!=p->back->w || r.h!=p->back->h;
    surf_t *s=resize ? prepare(p,r.w,r.h) : NULL;
    if (resize && !s) return false;
    if (p->native) {
        win_set_rect(p->native,r);
        if (p->native->r.w!=r.w || p->native->r.h!=r.h) {
            if (s) surf_free(s);
            return false;
        }
    }
    p->x=r.x; p->y=r.y;
    if (s) { replace(p,s); p->size_pending=true; notify_size(p); }
    return true;
}
bool kwg_title(u64 hwnd,const u16 *title) {
    host_window *p=find(hwnd);
    if (!p) return false;
    title_utf8(p->title,title);
    if (p->native && wm_valid(p->native)) win_set_title(p->native,p->title);
    return true;
}
void kwg_client(u64 hwnd,i32 *w,i32 *h) {
    host_window *p=find(hwnd);
    if (w) *w=p ? p->back->w : (hwnd ? 0 : screen.w);
    if (h) *h=p ? p->back->h : (hwnd ? 0 : screen.h);
}
void kwg_destroy(u64 hwnd) {
    host_window *p=find(hwnd);
    if (!p) return;
    if (focused==hwnd) focused=0;
    detach(p);
    kwg_release_objects(hwnd);
    replace(p,NULL);
    *p=(host_window){0};
}
void kwg_reset(void) {
    queue=NULL;
    for (int i=0;i<KWG_WINDOWS;++i) if (windows[i].hwnd) kwg_destroy(windows[i].hwnd);
    kwg_release_objects(0);
    focused=0;
}
void kwg_bind(kwg_post_fn post) { kwg_reset(); queue=post; }

void kwg_poll(void) {
    if (!queue || polling) return;
    polling=true;
    sys_pump();
    wm_input();
    wm_tick();
    sync_focus();
    for (int i=0;i<KWG_WINDOWS;++i) {
        host_window *p=&windows[i];
        if (!p->hwnd) continue;
        if (p->native && p->minimized!=p->native->minimized) {
            p->minimized=p->native->minimized;
            p->size_pending=true;
        }
        notify_size(p);
        notify_close(p);
    }
    wm_compose();
    polling=false;
}
