/*
 * Use the real win_user32.c and kwin_vm.c. The only substitutes are
 * physical RAM, CPU registers, clock, and a deterministic headless WM.
 * This is not a GUI screenshot test: the integrating QEMU run is mandatory.
 */
#include "win_user32.h"
#include "win_gui.h"
#include "win_user32_display.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void kwu_read_display(kwu_display *out) {
    *out=(kwu_display){.width=1280,.height=720,.work_x=0,.work_y=20,.work_w=1280,.work_h=670,
          .border=4,.caption=24,.cursor_w=19,.cursor_h=20,.double_click_ms=376,.swap_mouse=true};
}
static unsigned long checks;
#define CHECK(e) do { checks++; if (!(e)) { fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #e); exit(1); } } while (0)
#define PG 4096u
#define RX (KWIN_VM_R | KWIN_VM_X)
#define RW (KWIN_VM_R | KWIN_VM_W)
#define CODE 0x401000u
#define DATA 0x402000u
#define MESSAGE (DATA+PG-16)
#define PAINT (DATA+0x100u)
#define CLASS (DATA+0x200u)
#define NAME (DATA+0x300u)
#define TITLE (DATA+0x400u)
#define RECT (DATA+0x500u)
#define TEXT (DATA+0x600u)
#define LIMIT (DATA+PG*2)
#define STACK 0x6fff0000u
#define STACK_TOP (STACK+PG)
#define INSTANCE 0x400000u
#define VISIBLE 0x10000000u

u64 kwin_vm_test_cr3, kwin_vm_test_cr4, kwin_vm_test_efer;
bool kwin_vm_test_nx = true;
static _Alignas(4096) u64 kernel_root[512];
static unsigned allocs;
void *phys_to_virt(u64 p) { return (void *)(uintptr_t)p; }
u64 virt_to_phys(void *p) { return (u64)(uintptr_t)p; }
void klog(const char *fmt, ...) { (void)fmt; CHECK(0); }
void *kmalloc_try(size_t n) { void *p=malloc(n); CHECK(p); ++allocs; return p; }
void kfree(void *p) { CHECK(allocs > 0); --allocs; free(p); }
static u64 ticks;
u64 time_ms(void) { return ticks; }
static kwin_vm *vm, *bound;
static kwg_post_fn post;
static bool refuse_create, refuse_show;
static unsigned polls, live_count;
typedef struct { u64 hwnd; i32 width, height; bool visible; } surface;
static surface windows[KWG_WINDOWS];
static u64 dcs[KWG_DCS];

static surface *find(u64 id) {
    for (unsigned i=0; i<KWG_WINDOWS; i++) if (id && windows[i].hwnd==id) return &windows[i];
    return NULL;
}
#ifdef KWG_GEOMETRY_API
void kwg_style(uint64_t id,u32 style) { (void)style; CHECK(find(id)); }
bool kwg_focus(uint64_t id) { return find(id) && find(id)->visible; }
bool kwg_client_origin(u64 id,i32 *x,i32 *y) {
    if (id && !find(id)) return false;
    *x=id?90:0; *y=id?60:0; return true;
}
void kwg_cursor(i32 *x,i32 *y) { *x=123; *y=456; }
bool kwg_outer(u64 id,i32 *l,i32 *t,i32 *r,i32 *b) {
    surface *s=find(id); if (id && !s) return false;
    *l=id?86:0; *t=id?32:0; *r=id?s->width+94:1280; *b=id?s->height+64:720;
    return true;
}
#endif
void kwg_bind_vm(kwin_vm *v) { bound=v; }
void kwg_bind(kwg_post_fn fn) {
    post=fn;
    bound=NULL;
    memset(windows,0,sizeof windows);
    memset(dcs,0,sizeof dcs);
    live_count=0;
}
bool kwg_create(u64 id, const u16 *s, i32 x, i32 y, i32 w, i32 h) {
    (void)x; (void)y; (void)s;
    CHECK(bound==vm && id && !find(id));
    if (refuse_create || w<=0 || h<=0) return false;
    for (unsigned i=0;i<KWG_WINDOWS;i++) if (!windows[i].hwnd) {
        windows[i]=(surface){id,w,h,false};
        ++live_count;
        return true;
    }
    return false;
}
bool kwg_show(u64 id, bool visible) {
    surface *s=find(id); CHECK(s);
    if (refuse_show) return false;
    s->visible=visible;
    if (visible) { post(id,7,0,0); post(id,5,0,(u16)s->width|((u32)(u16)s->height<<16)); }
    return true;
}
bool kwg_move(u64 id,i32 x,i32 y,i32 w,i32 h) {
    (void)x; (void)y;
    surface *s=find(id); CHECK(s);
    s->width=w; s->height=h;
    post(id,5,0,(u16)w|((u32)(u16)h<<16));
    return true;
}
bool kwg_title(u64 id, const u16 *s) { CHECK(find(id) && s); return true; }
void kwg_client(u64 id, i32 *x, i32 *y) {
    if (!id) { *x=1280; *y=720; return; }
    surface *s=find(id); CHECK(s);
    *x=s->width; *y=s->height;
}
void kwg_destroy(u64 id) {
    surface *s=find(id); CHECK(s);
    *s=(surface){0}; --live_count;
    for (unsigned i=0;i<KWG_DCS;i++) if (dcs[i]==id) dcs[i]=0;
}
u64 kwg_begin(u64 id) {
    CHECK(find(id));
    for (unsigned i=0;i<KWG_DCS;i++) if (!dcs[i]) {
        dcs[i]=id;
        return 0x65000000u+i;
    }
    return 0;
}
static i32 region[4];
bool kwg_clip(u64 id,u64 dc,i32 left,i32 top,i32 right,i32 bottom) {
    u64 index=dc-0x65000000u;
    CHECK(index<KWG_DCS && dcs[index]==id);
    region[0]=left; region[1]=top; region[2]=right; region[3]=bottom;
    return true;
}
bool kwg_end(u64 id,u64 dc) {
    u64 index=dc-0x65000000u;
    if (index >= KWG_DCS || dcs[index]!=id) return false;
    dcs[index]=0;
    return true;
}
void kwg_poll(void) { CHECK(bound==vm); polls++; }

typedef struct {
    u64 hwnd;
    u32 msg,pad;
    u64 wp,lp;
    u32 time;
    i32 x,y;
    u32 reserved;
} msg_t;
static kwu_result raw_call(u32 op, const u64 a[12]) {
    kwu_result r = {0};
    CHECK(kwu_call(vm,op,a,&r));
    CHECK(!(r.proc && (r.error || r.wait)));
    CHECK(!r.proc || kwin_vm_check(vm,r.proc,1,RX));
    return r;
}
static u32 sync_count, notices[10];
static u64 creation_address;
static bool reject_nc, reject_create;
static kwu_result call(u32 op, const u64 a[12]) {
    kwu_result out=raw_call(op,a);
    if (!out.sync) return out;
    sync_count=0;
    u64 sp=STACK_TOP-40, caller=CODE+96;
    CHECK(kwin_vm_write(vm,sp,&caller,8));
    struct regs r={.rsp=sp,.rip=CODE+20,.cs=0x23};
    struct regs bogus=r;
    bogus.cs=0x08; CHECK(!kwu_arm(vm,&bogus,&out));
    bogus=r; bogus.rsp=STACK+8; CHECK(!kwu_arm(vm,&bogus,&out));
    bogus=r; bogus.rsp=CODE+88; CHECK(!kwu_arm(vm,&bogus,&out));
    CHECK(kwu_arm(vm,&r,&out));
    while (r.rip!=CODE+20) {
        CHECK(r.rip==out.proc && r.rcx==out.hwnd && r.rsp==sp-48 && r.r8==out.wp);
        CHECK(sync_count<10);
        notices[sync_count++]=(u32)r.rdx;
        bool accepted=true;
        if (op==KWU_EnumDisplayMonitors) { CHECK(r.r8>=KWU_DISPLAY_VA && r.r8<KWU_DISPLAY_VA+PG); }
        else if (r.rdx==0x81) {
            creation_address=r.r9;
            accepted=!reject_nc;
        } else if (r.rdx==1) {
            CHECK(creation_address==r.r9);
            accepted=!reject_create;
        } else if (r.rdx==2 || r.rdx==0x82) {
            CHECK(raw_call(KWU_IsWindow,(u64[12]){r.rcx}).value==1);
            CHECK(!raw_call(KWU_DestroyWindow,(u64[12]){r.rcx}).value);
        } else if (r.rdx==15) {
            CHECK(!raw_call(KWU_UpdateWindow,(u64[12]){r.rcx}).sync);
            CHECK(raw_call(KWU_BeginPaint,(u64[12]){r.rcx,PAINT}).value);
            CHECK(raw_call(KWU_EndPaint,(u64[12]){r.rcx,PAINT}).value);
        } else CHECK(0);
        u64 gate=0;
        CHECK(kwin_vm_read(vm,&gate,r.rsp,8) && gate==KWU_GATE_VA);
        r.rip=gate+KWU_GATE_AFTER;
        r.rsp+=8;
        r.rax=KWU_COMPLETE;
        r.rcx=(r.rdx==0x81) ? accepted : (accepted ? 0 : UINT64_MAX);
        bogus=r; bogus.rip++; CHECK(!kwu_complete(vm,&bogus));
        bogus=r; bogus.rsp+=16; CHECK(!kwu_complete(vm,&bogus));
        bogus=r; bogus.cs=8; CHECK(!kwu_complete(vm,&bogus));
        bogus=r; bogus.rax++; CHECK(!kwu_complete(vm,&bogus));
        bogus=r;
        CHECK(kwu_complete(vm,&r));
    }
    CHECK(r.rsp==sp && !kwu_complete(vm,&bogus));
    return (kwu_result){.value=r.rax};
}
#define CALL(name,...) call(KWU_##name,(const u64[12]){__VA_ARGS__})
#define PUT(address, obj) CHECK(kwin_vm_write(vm,address,&(obj),sizeof(obj)))
#define GET(address, obj) CHECK(kwin_vm_read(vm,&(obj),address,sizeof(obj)))
static msg_t read_message(void) {
    msg_t m;
    GET(MESSAGE,m);
    CHECK(!m.pad && !m.reserved);
    return m;
}
static msg_t take(u32 code) {
    kwu_result r=CALL(GetMessageW,MESSAGE,0,0,0);
    CHECK(!r.wait && !r.error && r.value==(code!=18));
    msg_t m=read_message();
    CHECK(m.msg==code);
    return m;
}
static kwu_result dispatch(u64 hwnd,u32 code) {
    msg_t m=take(code);
    CHECK(m.hwnd==hwnd);
    kwu_result r=CALL(DispatchMessageW,MESSAGE);
    CHECK(r.proc==CODE && r.hwnd==hwnd && r.msg==code && r.wp==m.wp && r.lp==m.lp);
    return r;
}
static void seed(void) {
    u16 name[]={'S','i','g','n','a','l',0};
    u16 title[]={'L','a','b',' ',0x2736,0};
    u64 cls[10]={0,CODE,16ull<<32,INSTANCE,0,0,0,0,NAME,0};
    PUT(CLASS,cls); PUT(NAME,name); PUT(TITLE,title);
}
static kwin_vm *image(void) {
    kwin_vm *v=kwin_vm_create();
    CHECK(v && kwin_vm_map(v,CODE,PG,RX,NULL,0));
    CHECK(kwin_vm_map(v,DATA,PG,RW,NULL,0));
    CHECK(kwin_vm_map(v,DATA+PG,PG,RW,NULL,0));
    CHECK(kwin_vm_map(v,STACK,PG,RW,NULL,0));
    CHECK(kwin_vm_map(v,KWU_SCRATCH_VA,PG,RW,NULL,0));
    CHECK(kwu_map_callbacks(v) && !kwu_map_callbacks(v));
    CHECK(kwin_vm_seal(v));
    return v;
}
#define CREATE(key,style) CALL(CreateWindowExW,0,key,TITLE,style,0x80000000u,0x80000000u,480,280,0,0,INSTANCE,0x1357)
static void startup(void) {
    kwin_vm_test_cr3=virt_to_phys(kernel_root);
    kwin_vm *bad=kwin_vm_create();
    CHECK(!kwu_open(NULL) && !kwu_open(bad));
    CHECK(kwin_vm_map(bad,KWU_SCRATCH_VA,PG,RX,NULL,0));
    CHECK(!kwu_open(bad));
    kwin_vm_destroy(bad);
    vm=image();
    CHECK(kwu_open(vm) && !kwu_open(vm));
    CHECK(bound==vm && post);
    kwin_vm *other=image();
    kwu_result r;
    CHECK(!kwu_open(other));
    CHECK(!kwu_call(other,KWU_PostQuitMessage,(u64[12]){4},&r));
    kwu_close(other);
    CHECK(bound==vm);
    kwin_vm_destroy(other);
    CHECK(!kwu_call(vm,KWU_END,(u64[12]){0},&r));
    CHECK(!kwu_call(vm,KWU_BASE-1,(u64[12]){0},&r));
    CHECK(!kwu_call(vm,KWU_GetMessageW,NULL,&r));
    CHECK(!kwu_call(vm,KWU_GetMessageW,(u64[12]){0},NULL));
    CHECK(CALL(GetMessageW,MESSAGE,0,0,0).wait);
    CHECK(!CALL(PeekMessageW,MESSAGE,0,0,0,0).value);
    CHECK(CALL(WaitMessage,0).wait);
    CHECK(CALL(GetMessageW,CODE,0,0,0).value==UINT32_MAX);
    CHECK(CALL(GetMessageW,LIMIT-47,0,0,0).error==998);
    CHECK(CALL(GetMessageW,MESSAGE,2,0,0).error==1400);
    CHECK(CALL(GetMessageW,MESSAGE,0,50,5).error==87);
    CHECK(CALL(GetMessageW,MESSAGE,0,0,0x10000).error==87);
    CHECK(CALL(RegisterClassW,UINT64_MAX).error==998);
    CHECK(CALL(RegisterClassW,LIMIT-71).error==998);
    seed();
}
static void lifecycle(void) {
    u64 cls[10];
    GET(CLASS,cls);
    cls[1]=DATA; PUT(CLASS,cls);
    CHECK(CALL(RegisterClassW,CLASS).error==487);
    cls[1]=CODE; cls[2]=129ull<<32; PUT(CLASS,cls);
    CHECK(CALL(RegisterClassW,CLASS).error==50);
    cls[2]=16ull<<32; cls[8]=LIMIT-1; PUT(CLASS,cls);
    CHECK(CALL(RegisterClassW,CLASS).error==998);
    cls[8]=NAME; PUT(CLASS,cls);
    CHECK(CALL(RegisterClassExW,CLASS).error==87);
    u64 atom=CALL(RegisterClassW,CLASS).value;
    CHECK(atom==0xc000);
    CHECK(CALL(RegisterClassW,CLASS).error==1410);
    CHECK(CREATE(0,0).error==1407 && CREATE(LIMIT-1,0).error==1407);
    CHECK(CREATE(NAME,0x40000000).error==50);
    CHECK(CALL(CreateWindowExW,0,NAME,TITLE,0,0,0,500,200,0,0,99,0).error==1407);
    CHECK(CALL(CreateWindowExW,0,NAME,LIMIT-1,0,0,0,500,200,0,0,INSTANCE,0).error==998);
    refuse_create=true; CHECK(!CREATE(NAME,0).value && !live_count); refuse_create=false;
    refuse_show=true; CHECK(!CREATE(NAME,VISIBLE).value && !live_count); refuse_show=false;
    CHECK(CALL(GetMessageW,MESSAGE,0,0,0).wait);
    u64 hwnd=CREATE(atom,0).value;
    CHECK(hwnd && live_count==1 && !find(hwnd)->visible);
    CHECK(sync_count==2 && notices[0]==0x81 && notices[1]==1);
    CHECK(CALL(IsWindow,hwnd).value && !CALL(IsWindowVisible,hwnd).value);
    CHECK(CALL(UnregisterClassW,NAME,INSTANCE).error==1412);
    CHECK(!CALL(ShowWindow,hwnd,5).value);
    CHECK(CALL(ShowWindow,hwnd,5).value && CALL(IsWindowVisible,hwnd).value);
    CHECK(CALL(GetFocus,0).value==hwnd && CALL(GetActiveWindow,0).value==hwnd);
    CHECK(CALL(FindWindowW,NAME,TITLE).value==hwnd);
    CHECK(CALL(FindWindowW,atom,0).value==hwnd);
    CHECK(CALL(GetWindowTextLengthW,hwnd).value==5);
    CHECK(CALL(GetWindowTextW,hwnd,TEXT,4).value==3);
    u16 short_title[4]; GET(TEXT,short_title);
    CHECK(short_title[0]=='L' && short_title[2]=='b' && !short_title[3]);
    CHECK(CALL(GetClassNameW,hwnd,CODE,22).error==998);
    CHECK(CALL(GetClassNameW,hwnd,LIMIT-14,22).value==6);
    CHECK(CALL(SetWindowTextW,hwnd,LIMIT-14).value==1);
    CHECK(CALL(GetWindowTextLengthW,hwnd).value==6);
    CHECK(CALL(SetWindowTextW,hwnd,LIMIT-1).error==998);
    CHECK(CALL(SetWindowTextW,hwnd,TITLE).value);
    CHECK(CALL(GetClientRect,hwnd,RECT).value);
    i32 rc[4]; GET(RECT,rc); CHECK(!rc[0] && !rc[1] && rc[2]==480 && rc[3]==280);
    CHECK(CALL(GetClientRect,CALL(GetDesktopWindow,0).value,RECT).value);
    GET(RECT,rc); CHECK(rc[2]==1280 && rc[3]==720);
    CHECK(CALL(GetClientRect,hwnd,CODE).error==998);

    CHECK(creation_address==KWU_SCRATCH_VA);
    u64 cs[10]; GET(creation_address,cs);
    CHECK(cs[0]==0x1357 && cs[1]==INSTANCE && cs[7]==creation_address+272 &&
          cs[8]==creation_address+80);
    dispatch(hwnd,7);
    dispatch(hwnd,5);
    dispatch(hwnd,24);
    CHECK(CALL(PeekMessageW,MESSAGE,0,15,15,0).value==1);
    CHECK(CALL(GetMessageW,MESSAGE,0,1,1).wait);
    dispatch(hwnd,15);
    CHECK(CALL(GetUpdateRect,hwnd,RECT,0).value);
    CHECK(CALL(BeginPaint,hwnd,LIMIT-71).error==998);
    CHECK(CALL(BeginPaint,hwnd,CODE).error==998);
    u64 dc=CALL(BeginPaint,hwnd,PAINT).value;
    CHECK(dc && CALL(BeginPaint,hwnd,PAINT).error==6);
    u32 paint[18]; GET(PAINT,paint);
    CHECK(paint[0]==dc && !paint[1] && paint[2] && !paint[3] && !paint[4] &&
          paint[5]==480 && paint[6]==280);
    for (int i=7;i<18;i++) CHECK(!paint[i]);
    CHECK(!CALL(GetUpdateRect,hwnd,RECT,0).value);
    CHECK(CALL(ReleaseDC,hwnd,dc).error==6);
    CHECK(CALL(EndPaint,hwnd,RECT).error==6);
    CHECK(CALL(EndPaint,hwnd,LIMIT-71).error==998);
    CHECK(CALL(EndPaint,hwnd,PAINT).value==1);
    CHECK(!CALL(EndPaint,hwnd,PAINT).value);
    CHECK(CALL(GetMessageW,MESSAGE,0,0,0).wait);
    u64 dc2=CALL(GetDC,hwnd).value;
    CHECK(dc2 && CALL(ReleaseDC,hwnd,dc2).value && !CALL(ReleaseDC,hwnd,dc2).value);

    CHECK(post(hwnd,0x201,1,0x00780049));
    dispatch(hwnd,0x201);
#ifdef KWG_GEOMETRY_API
    CHECK(CALL(GetMessagePos,0).value==0x00b400a3);
    CHECK(CALL(GetWindowRect,hwnd,RECT).value);
    GET(RECT,rc); CHECK(rc[0]==86 && rc[1]==32 && rc[2]==574 && rc[3]==344);
    CHECK(CALL(GetCursorPos,RECT).value);
    GET(RECT,rc); CHECK(rc[0]==123 && rc[1]==456);
    CHECK(CALL(ScreenToClient,hwnd,RECT).value);
    GET(RECT,rc); CHECK(rc[0]==33 && rc[1]==396);
    CHECK(CALL(ClientToScreen,hwnd,RECT).value);
    GET(RECT,rc); CHECK(rc[0]==123 && rc[1]==456);
    CHECK(CALL(MapWindowPoints,hwnd,0,RECT,2).value==0x003c005a);
    GET(RECT,rc); CHECK(rc[0]==213 && rc[1]==516 && rc[2]==664 && rc[3]==404);
    CHECK(CALL(MapWindowPoints,hwnd,0,RECT,65).error==87);
    rc[2]=INT32_MAX; PUT(RECT,rc);
    CHECK(CALL(MapWindowPoints,hwnd,0,RECT,2).error==87);
    GET(RECT,rc); CHECK(rc[0]==213 && rc[1]==516 && rc[2]==INT32_MAX);
    CHECK(CALL(SetFocus,hwnd).value==hwnd && CALL(SetActiveWindow,hwnd).value==hwnd);
    CHECK(CALL(SetForegroundWindow,hwnd).value==1);
#else
    CHECK(CALL(GetMessagePos,0).value==0x00780049);
#endif
    CHECK(CALL(InvalidateRect,hwnd,0,0).value);
    dispatch(hwnd,15);
    CHECK(CALL(BeginPaint,hwnd,PAINT).value && CALL(EndPaint,hwnd,PAINT).value);
    CHECK(post(hwnd,0x100,0x20,1));
    CHECK(post(hwnd,0x102,0x20,1));
    CHECK(CALL(GetAsyncKeyState,0x20).value==0x8001);
    CHECK(CALL(GetAsyncKeyState,0x20).value==0x8000);
    CHECK(!CALL(GetKeyState,0x20).value);
    CHECK(!CALL(GetKeyboardState,CODE).value);
    dispatch(hwnd,0x100);
    CHECK(CALL(TranslateMessage,MESSAGE).value);
    CHECK(CALL(GetKeyState,0x20).value==0x8000);
    CHECK(CALL(GetKeyboardState,TEXT).value);
    u8 keys[256]; GET(TEXT,keys); CHECK(keys[32]==0x80);
    CHECK(post(hwnd,0x101,0x20,0xc0000001u));
    CHECK(!CALL(GetAsyncKeyState,0x20).value && CALL(GetKeyState,0x20).value==0x8000);
    dispatch(hwnd,0x102);
    CHECK(!CALL(TranslateMessage,MESSAGE).value);
    dispatch(hwnd,0x101);
    CHECK(!CALL(GetKeyState,0x20).value);
    CHECK(CALL(GetMessageW,MESSAGE,0,0,0).wait);
    CHECK(post(hwnd,16,0,0));
    dispatch(hwnd,16);
    CHECK(CALL(DestroyWindow,hwnd).value && !live_count);
    CHECK(!CALL(IsWindow,hwnd).value && !CALL(DestroyWindow,hwnd).value);
    CHECK(!post(hwnd,0x201,1,0x00780049));
    CHECK(sync_count==2 && notices[0]==2 && notices[1]==0x82);
    CHECK(CALL(DispatchMessageW,MESSAGE).error==1400);
    CHECK(!CALL(PostQuitMessage,42).value);
    CHECK(CALL(PeekMessageW,MESSAGE,0,0x100,0x104,0).value);
    CHECK(read_message().msg==18 && read_message().wp==42);
    CHECK(take(18).wp==42);
    CHECK(CALL(GetMessageW,MESSAGE,0,0,0).wait);
    CHECK(CALL(UnregisterClassW,NAME,INSTANCE).value);
    CHECK(CALL(UnregisterClassW,atom,INSTANCE).error==1411);
    kwu_counters count;
    kwu_stats(vm,&count);
    CHECK(count.created==1 && count.shown==1 && count.closed==2 &&
          count.painted==2 && count.input==4 && count.dispatched==18);
}
static void properties_timers(void) {
    seed();
    u32 cb=80; PUT(CLASS,cb);
    u64 atom=CALL(RegisterClassExW,CLASS).value;
    CHECK(atom && atom!=0xc000);
    u64 hwnd=CREATE(NAME,0).value;
    CHECK(hwnd);
    CHECK(sync_count==2 && notices[0]==0x81 && notices[1]==1);
    CHECK(CALL(GetWindowLongPtrW,hwnd,-6).value==INSTANCE);
    CHECK(CALL(GetWindowLongPtrW,hwnd,-4).value==CODE);
    CHECK(CALL(SetWindowLongPtrW,hwnd,-4,DATA).error==487);
    CHECK(CALL(SetWindowLongPtrW,hwnd,-4,CODE+16).value==CODE);
    CHECK(CALL(SendMessageW,hwnd,0x500,11,12).proc==CODE+16);
    CHECK(CALL(SetWindowLongPtrW,hwnd,-4,CODE).value==CODE+16);
    CHECK(CALL(CallWindowProcW,DATA,hwnd,15,0,0).error==487);
    CHECK(CALL(CallWindowProcW,CODE,hwnd,15,0,0).proc==CODE);
    CHECK(CALL(SetWindowLongPtrW,hwnd,-21,0xdeadbeef12345678ull).value==0);
    CHECK(CALL(GetWindowLongPtrW,hwnd,-21).value==0xdeadbeef12345678ull);
    CHECK(CALL(SetWindowLongPtrW,hwnd,8,0x1111222233334444ull).value==0);
    CHECK(CALL(GetWindowLongW,hwnd,8).value==0x33334444);
    CHECK(CALL(GetWindowLongW,hwnd,12).value==0x11112222);
    CHECK(CALL(GetWindowLongW,hwnd,13).error==1413);
    CHECK(CALL(GetWindowLongPtrW,hwnd,9).error==1413);
    CHECK(CALL(SetWindowLongPtrW,hwnd,INT32_MAX,3).error==1413);
    CHECK(CALL(GetWindowLongPtrW,hwnd,INT32_MIN).error==1413);

    CHECK(CALL(MoveWindow,hwnd,-20,11,620,300,1).value);
    dispatch(hwnd,5);
    CHECK(CALL(ValidateRect,hwnd,0).value);
    i32 box[] = {-4,8,68,33}; PUT(RECT,box);
    CHECK(CALL(InvalidateRect,hwnd,RECT,1).value);
    CHECK(CALL(GetUpdateRect,hwnd,RECT,0).value);
    GET(RECT,box);
    CHECK(!box[0] && box[1]==8 && box[2]==68 && box[3]==33);
    CHECK(CALL(UpdateWindow,hwnd).value);
    CHECK(sync_count==1 && notices[0]==15);
    CHECK(!memcmp(region,box,sizeof region));
    CHECK(CALL(ValidateRect,hwnd,RECT).value);
    CHECK(!CALL(GetUpdateRect,hwnd,0,0).value);
    CHECK(CALL(InvalidateRect,hwnd,LIMIT-15,0).error==998);
    CHECK(CALL(GetUpdateRect,hwnd,CODE,0).error==998);

    CHECK(CALL(SetTimer,hwnd,12,1,DATA).error==487);
    CHECK(CALL(SetTimer,hwnd,12,1,0).value==12);
    ticks=9;
    CHECK(!CALL(PeekMessageW,MESSAGE,0,0,0,1).value);
    ticks=10;
    CHECK(CALL(PeekMessageW,MESSAGE,0,0,0,0).value);
    CHECK(read_message().wp==12);
    CHECK(take(0x113).time==10);
    CHECK(CALL(GetMessageTime,0).value==10);
    CHECK(CALL(KillTimer,hwnd,12).value && !CALL(KillTimer,hwnd,12).value);
    u64 id=CALL(SetTimer,0,0,10,CODE+32).value;
    CHECK(id);
    ticks=20;
    CHECK(take(0x113).wp==id);
    kwu_result r=CALL(DispatchMessageW,MESSAGE);
    CHECK(r.proc==CODE+32 && r.wp==id && r.msg==0x113 && r.lp==20);
    CHECK(CALL(KillTimer,0,id).value);
    CHECK(CALL(DefWindowProcW,hwnd,16,0,0).value==0);
    CHECK(sync_count==2 && notices[0]==2 && notices[1]==0x82);
    CHECK(CALL(UnregisterClassW,atom,INSTANCE).value);
}
static u64 packed(i32 x, i32 y) { return (u32)x | ((u64)(u32)y << 32); }
static void rectangles(void) {
    CHECK(CALL(SetRect,RECT,-9,-11,32,14).value);
    CHECK(CALL(PtInRect,RECT,packed(-9,-11)).value);
    CHECK(!CALL(PtInRect,RECT,packed(-10,-11)).value);
    CHECK(!CALL(PtInRect,RECT,packed(32,-10)).value);
    CHECK(!CALL(PtInRect,RECT,packed(31,14)).value);
    CHECK(!CALL(IsRectEmpty,RECT).value);
    CHECK(CALL(CopyRect,TEXT,RECT).value && CALL(EqualRect,TEXT,RECT).value);
    CHECK(CALL(OffsetRect,TEXT,12,8).value && !CALL(EqualRect,TEXT,RECT).value);
    CHECK(CALL(IntersectRect,TEXT,TEXT,RECT).value);
    i32 r[4]; GET(TEXT,r);
    CHECK(r[0]==3 && r[1]==-3 && r[2]==32 && r[3]==14);
    CHECK(CALL(InflateRect,TEXT,4,-1).value);
    GET(TEXT,r);
    CHECK(r[0]==-1 && r[1]==-2 && r[2]==36 && r[3]==13);
    CHECK(CALL(UnionRect,RECT,TEXT,RECT).value);
    GET(RECT,r);
    CHECK(r[0]==-9 && r[1]==-11 && r[2]==36 && r[3]==14);
    CHECK(CALL(SetRect,TEXT,36,-11,54,10).value);
    CHECK(!CALL(IntersectRect,TEXT,TEXT,RECT).value && CALL(IsRectEmpty,TEXT).value);
    GET(TEXT,r);
    CHECK(!r[0] && !r[1] && !r[2] && !r[3]);
    CHECK(CALL(UnionRect,TEXT,TEXT,RECT).value && CALL(EqualRect,TEXT,RECT).value);
    CHECK(CALL(SetRectEmpty,RECT).value && CALL(IsRectEmpty,RECT).value);
    CHECK(CALL(SetRect,TEXT,18,14,16,15).value && CALL(IsRectEmpty,TEXT).value);
    CHECK(!CALL(UnionRect,TEXT,TEXT,RECT).value && CALL(EqualRect,TEXT,RECT).value);
    CHECK(CALL(SetRect,TEXT,INT32_MAX,INT32_MIN,INT32_MIN,INT32_MAX).value);
    CHECK(CALL(OffsetRect,TEXT,1,-1).value);
    GET(TEXT,r);
    CHECK(r[0]==INT32_MIN && r[1]==INT32_MAX && r[2]==INT32_MIN+1 && r[3]==INT32_MAX-1);
    CHECK(CALL(InflateRect,TEXT,INT32_MIN,INT32_MIN).value);
    GET(TEXT,r);
    CHECK(!r[0] && r[1]==-1 && r[2]==1 && r[3]==-2);
    CHECK(CALL(SetRect,CODE,1,1,2,2).error==998);
    CHECK(CALL(SetRectEmpty,LIMIT-15).error==998);
    CHECK(CALL(PtInRect,LIMIT-15,0).error==998);
    CHECK(CALL(IntersectRect,TEXT,RECT,LIMIT-1).error==998);
    GET(TEXT,r); CHECK(!r[0] && r[1]==-1 && r[2]==1 && r[3]==-2);
}
static void monitor_callbacks(u64 monitor) {
    CHECK(kwin_vm_check(vm,KWU_DISPLAY_VA,PG,RW));
    CHECK(!kwin_vm_check(vm,KWU_DISPLAY_VA,1,KWIN_VM_X));
    CHECK(CALL(EnumDisplayMonitors,1,0,CODE,0).error==50);
    CHECK(CALL(EnumDisplayMonitors,0,0,DATA,0).error==487);
    CHECK(CALL(EnumDisplayMonitors,0,LIMIT-15,CODE,0).error==998);
    CHECK(CALL(SetRect,RECT,-10,-10,-1,50).value);
    kwu_result none=raw_call(KWU_EnumDisplayMonitors,(u64[12]){0,RECT,CODE,0});
    CHECK(!none.sync && !none.proc && none.value);
    CHECK(CALL(SetRect,RECT,-10,12,50,960).value);
    kwu_result outer=raw_call(KWU_EnumDisplayMonitors,(u64[12]){0,RECT,CODE,0x1122334455667788ull});
    CHECK(outer.sync && outer.proc==CODE && outer.hwnd==monitor &&
          !outer.msg && outer.wp==KWU_DISPLAY_VA && outer.lp==0x1122334455667788ull);
    u64 sp=STACK_TOP-40, caller=CODE+96;
    PUT(sp,caller);
    struct regs r={.rsp=sp,.rip=CODE+20,.cs=0x23};
    CHECK(kwu_arm(vm,&r,&outer));
    CHECK(r.rcx==monitor && !r.rdx && r.r8==outer.wp && r.r9==outer.lp);
    i32 clip[4]; GET(r.r8,clip);
    CHECK(clip[0]==0 && clip[1]==0 && clip[2]==1280 && clip[3]==720);
    kwu_result inner=raw_call(KWU_EnumDisplayMonitors,(u64[12]){0,0,CODE+16,99});
    CHECK(inner.sync && inner.wp==outer.wp+16);
    struct regs s={.rsp=sp-96,.rip=CODE+48,.cs=0x23};
    PUT(s.rsp,caller);
    CHECK(kwu_arm(vm,&s,&inner));
    CHECK(s.rcx==monitor && s.r8==inner.wp && s.r9==99);
    GET(s.r8,clip);
    CHECK(!clip[0] && !clip[1] && clip[2]==1280 && clip[3]==720);
    CHECK(CALL(SetRectEmpty,s.r8).value);
    s.rip=KWU_GATE_VA+KWU_GATE_AFTER; s.rsp+=8; s.rax=KWU_COMPLETE; s.rcx=0;
    CHECK(kwu_complete(vm,&s) && !s.rax && s.rip==CODE+48 && s.rsp==sp-96);
    GET(r.r8,clip);
    CHECK(clip[0]==0 && clip[1]==0 && clip[2]==1280 && clip[3]==720);
    r.rip=KWU_GATE_VA+KWU_GATE_AFTER; r.rsp+=8; r.rax=KWU_COMPLETE; r.rcx=1;
    CHECK(kwu_complete(vm,&r) && r.rax==1 && r.rip==CODE+20 && r.rsp==sp);
    kwu_counters c; kwu_stats(vm,&c);
    CHECK(!c.depth && c.peak_depth>=2);
}
static void displays(void) {
    CHECK(CALL(GetSystemMetrics,0).value==1280 && CALL(GetSystemMetrics,1).value==720);
    CHECK(CALL(GetSystemMetrics,78).value==1280 && CALL(GetSystemMetrics,79).value==720);
    CHECK(CALL(GetSystemMetrics,80).value==1 && CALL(GetSystemMetrics,81).value==1);
    CHECK(CALL(GetSystemMetrics,23).value && CALL(GetSystemMetrics,13).value==19);
    CHECK(CALL(GetSystemMetrics,16).value==1272 && CALL(GetSystemMetrics,17).value==638);
    CHECK(CALL(GetDoubleClickTime,0).value==376);
    CHECK(CALL(SystemParametersInfoW,0x30,0,RECT,0).value);
    CHECK(CALL(SystemParametersInfoA,0x30,0,TEXT,0).value && CALL(EqualRect,TEXT,RECT).value);
    CHECK(CALL(SystemParametersInfoW,0x2f,0,TEXT,0).error==50);
    CHECK(CALL(SystemParametersInfoW,0x30,0,CODE,0).error==998);
    i32 rc[4]; GET(RECT,rc);
    CHECK(!rc[0] && rc[1]==20 && rc[2]==1280 && rc[3]==690);
    u64 m=CALL(MonitorFromPoint,packed(0,0),0).value;
    CHECK(m && CALL(MonitorFromPoint,packed(1279,719),0).value==m);
    CHECK(!CALL(MonitorFromPoint,packed(1280,719),0).value);
    CHECK(!CALL(MonitorFromPoint,packed(-1,719),0).value);
    CHECK(!CALL(MonitorFromPoint,packed(100,-1),0).value);
    CHECK(CALL(MonitorFromPoint,packed(-1,719),1).value==m);
    CHECK(CALL(MonitorFromPoint,packed(-1,719),2).value==m);
    CHECK(CALL(MonitorFromPoint,0,3).error==87);
    CHECK(CALL(MonitorFromRect,RECT,0).value==m);
    CHECK(CALL(MonitorFromWindow,CALL(GetDesktopWindow,0).value,0).value==m);
    CHECK(CALL(MonitorFromWindow,0x1234,0).error==1400);
    CHECK(CALL(MonitorFromRect,CODE-1,2).error==998);
    CHECK(CALL(SetRect,RECT,-12,-12,0,0).value);
    CHECK(!CALL(MonitorFromRect,RECT,0).value && CALL(MonitorFromRect,RECT,2).value==m);
    CHECK(CALL(GetMonitorInfoW,m+1,TEXT).error==1461);
    u32 size=104; PUT(TEXT,size);
    CHECK(CALL(GetMonitorInfoA,m,TEXT).error==87);
    CHECK(CALL(GetMonitorInfoW,m,TEXT).value);
    u32 info[26]; GET(TEXT,info);
    CHECK(info[0]==104 && info[1]==0 && info[2]==0 && info[3]==1280 && info[4]==720 &&
          !info[5] && info[6]==20 && info[7]==1280 && info[8]==690 && info[9]==1);
    const char expected[]="\\\\.\\DISPLAY1";
    u16 wname[32]; GET(TEXT+40,wname);
    for (u32 i=0;i<32;i++) CHECK(wname[i]==(i<sizeof expected ? expected[i] : 0));
    size=72; PUT(TEXT,size);
    CHECK(CALL(GetMonitorInfoA,m,TEXT).value);
    char narrow[32]; GET(TEXT+40,narrow);
    for (u32 i=0;i<32;i++) CHECK(narrow[i]==(i<sizeof expected ? expected[i] : 0));
    size=40; PUT(LIMIT-40,size);
    CHECK(CALL(GetMonitorInfoW,m,LIMIT-40).value);
    size=104; PUT(LIMIT-40,size);
    CHECK(CALL(GetMonitorInfoW,m,LIMIT-40).error==998);
    GET(LIMIT-40,size); CHECK(size==104);
    monitor_callbacks(m);
    size=840; PUT(TEXT,size);
    CHECK(CALL(EnumDisplayDevicesW,0,0,TEXT,0).value);
    u32 state; GET(TEXT+324,state); CHECK(state==5);
    GET(TEXT+4,wname);
    for (u32 i=0;i<32;++i) CHECK(wname[i]==(i<sizeof expected ? expected[i] : 0));
    CHECK(!CALL(EnumDisplayDevicesW,0,1,TEXT,0).value);
    CHECK(CALL(EnumDisplayDevicesW,0,0,TEXT,1).error==50);
    CHECK(CALL(EnumDisplayDevicesW,0,0,LIMIT-3,0).error==998);
    CHECK(CALL(EnumDisplayDevicesW,0,0,TEXT+8,0).error==87);
    CHECK(CALL(EnumDisplayDevicesW,TEXT+4,0,TEXT,0).value);
    GET(TEXT+324,state); CHECK(state==3);
    PUT(TEXT,wname);
    u16 bytes=220; PUT(RECT+68,bytes);
    CHECK(CALL(EnumDisplaySettingsExW,TEXT,UINT32_MAX,RECT,0).value);
    u32 mode[55]; GET(RECT,mode);
    CHECK(mode[18]==0x001c0020 && !mode[19] && !mode[20] && mode[42]==32 &&
          mode[43]==1280 && mode[44]==720 && !mode[45] && !mode[46]);
    CHECK(CALL(EnumDisplaySettingsW,0,0,RECT).value);
    CHECK(!CALL(EnumDisplaySettingsW,0,1,RECT).value);
    CHECK(!CALL(EnumDisplaySettingsW,0,UINT32_MAX-1,RECT).value);
    CHECK(CALL(EnumDisplaySettingsExW,0,0,RECT,1).error==50);
    CHECK(CALL(EnumDisplaySettingsW,0,0,UINT64_MAX-67).error==998);
    CHECK(CALL(EnumDisplaySettingsW,0,0,LIMIT-219).error==998);
    bytes=219; PUT(RECT+68,bytes);
    CHECK(CALL(EnumDisplaySettingsW,0,0,RECT).error==87);
}
static void names(void) {
    seed();
    u64 atom=CALL(RegisterClassW,CLASS).value;
    u64 a=CREATE(atom,0).value, b=CREATE(atom,0).value;
    CHECK(a && b && a!=b && CALL(MonitorFromWindow,a,0).value);
    u16 key[]={'F','i','r','s','t',0x2698,0};
    PUT(TEXT,key); key[0]='f'; PUT(RECT,key);
    u64 id=CALL(RegisterWindowMessageW,TEXT).value;
    CHECK(id==0xc000 && CALL(RegisterWindowMessageW,RECT).value==id);
    CHECK(CALL(RegisterWindowMessageW,LIMIT-1).error==998);
    CHECK(CALL(RegisterWindowMessageW,0).error==87);
    CHECK(CALL(SetPropW,a,0x123,1).error==50);
    CHECK(CALL(SetPropW,a,LIMIT-1,1).error==998);
    CHECK(CALL(SetPropW,a,TEXT,0x1122334455667788ull).value);
    CHECK(CALL(GetPropW,a,RECT).value==0x1122334455667788ull && !CALL(GetPropW,b,TEXT).value);
    CHECK(CALL(SetPropW,a,RECT,UINT64_MAX).value && CALL(GetPropW,a,TEXT).value==UINT64_MAX);
    CHECK(CALL(RemovePropW,a,TEXT).value==UINT64_MAX && !CALL(GetPropW,a,TEXT).value);
    for (u32 i=0;i<32;++i) {
        key[0]=(u16)(0x100+i); PUT(TEXT,key);
        CHECK(CALL(SetPropW,a,TEXT,50+i).value);
        CHECK(CALL(GetPropW,a,TEXT).value==50+i);
        if (i<31) CHECK(CALL(RegisterWindowMessageW,TEXT).value==id+i+1);
        else CHECK(CALL(RegisterWindowMessageW,TEXT).error==1816);
    }
    CHECK(CALL(SetPropW,b,TEXT,55).error==1816);
    CHECK(CALL(SetPropW,a,TEXT,87).value);
    CHECK(CALL(DestroyWindow,a).value);
    CHECK(CALL(GetPropW,a,TEXT).error==1400);
    CHECK(!CALL(GetPropW,b,TEXT).value && CALL(SetPropW,b,TEXT,99).value);
    CHECK(CALL(DestroyWindow,b).value && CALL(UnregisterClassW,atom,INSTANCE).value);
    CHECK(!live_count);
}

static void queue_waits(void) {
    const u32 all=0x1dff, posted=0x108, input_available=4, timeout=258;
    CHECK(CALL(GetQueueStatus,all).value==0);
    CHECK(CALL(GetQueueStatus,0x200).error==87);
    CHECK(CALL(MsgWaitForMultipleObjectsEx,0,0,0,all,input_available).value==timeout);
    CHECK(CALL(MsgWaitForMultipleObjects,0,0,0,0,all).value==timeout);
    kwu_result wrong=CALL(MsgWaitForMultipleObjectsEx,1,TEXT,0,all,0);
    CHECK(wrong.value==UINT32_MAX && wrong.error==50 && !wrong.wait);
    wrong=CALL(MsgWaitForMultipleObjectsEx,64,0,0,all,0);
    CHECK(wrong.value==UINT32_MAX && wrong.error==87);
    CHECK(CALL(MsgWaitForMultipleObjectsEx,0,0,0,all,2).error==50);
    CHECK(CALL(MsgWaitForMultipleObjectsEx,0,0,0,all,8).error==87);
    CHECK(CALL(MsgWaitForMultipleObjects,0,0,0,0,0x2000).error==87);
    /* A real trap blocks once, then the scheduler retries it unchanged.
     * A 32-bit uptime wrap must not renew this deadline. */
    ticks=UINT32_MAX-3;
    CHECK(CALL(MsgWaitForMultipleObjectsEx,0,0,10,all,4).wait);
    ticks+=9;
    CHECK(CALL(MsgWaitForMultipleObjectsEx,0,0,10,all,4).wait);
    ticks++;
    kwu_result done=CALL(MsgWaitForMultipleObjectsEx,0,0,10,all,4);
    CHECK(!done.wait && !done.error && done.value==timeout);

    CHECK(CALL(PostMessageW,0,0x8010,71,82).value);
    CHECK(CALL(WaitMessage,0).value);
    CHECK(CALL(GetQueueStatus,0x40).value==0); /* no cross-thread SendMessage */
    CHECK(CALL(GetQueueStatus,posted).value==0x01080108);
    CHECK(CALL(GetQueueStatus,posted).value==0x01080000);
    CHECK(CALL(WaitMessage,0).wait);
    CHECK(CALL(MsgWaitForMultipleObjectsEx,0,0,0,posted,0).value==timeout);
    CHECK(CALL(MsgWaitForMultipleObjectsEx,0,0,0,posted,4).value==0);
    CHECK(CALL(PeekMessageW,MESSAGE,0,0,0,0).value && read_message().wp==71);
    CHECK(CALL(MsgWaitForMultipleObjects,0,0,1,0,posted).value==timeout);
    CHECK(CALL(MsgWaitForMultipleObjectsEx,0,0,0,posted,5).value==0);
    CHECK(take(0x8010).lp==82 && !CALL(GetQueueStatus,all).value);
    CHECK(CALL(PostMessageW,0,0x8011,0,0).value);
    CHECK(!CALL(PeekMessageW,MESSAGE,0,0x8100,0x8101,0).value);
    CHECK(CALL(GetQueueStatus,posted).value==0x01080100);
    CHECK(take(0x8011).msg==0x8011);
    CHECK(CALL(SetTimer,0,0,12,0).value);
    CHECK(CALL(MsgWaitForMultipleObjectsEx,0,0,UINT32_MAX,0x10,4).wait);
    ticks+=12;
    done=CALL(MsgWaitForMultipleObjectsEx,0,0,UINT32_MAX,0x10,4);
    CHECK(!done.wait && !done.value && !done.error);
    CHECK(CALL(GetQueueStatus,0x10).value==0x00100010);
    CHECK(CALL(GetQueueStatus,0x10).value==0x00100000);
    CHECK(CALL(MsgWaitForMultipleObjectsEx,0,0,0,0x10,0).value==timeout);
    msg_t tick=take(0x113);
    CHECK(tick.hwnd==0 && tick.wp && CALL(KillTimer,0,tick.wp).value);

    seed();
    u64 atom=CALL(RegisterClassW,CLASS).value;
    u64 hwnd=CREATE(atom,VISIBLE).value;
    CHECK(hwnd && atom);
    CHECK(CALL(GetQueueStatus,0x20).value==0x00200020);
    CHECK(CALL(GetQueueStatus,0x20).value==0x00200000);
    CHECK(CALL(MsgWaitForMultipleObjectsEx,0,0,0,0x20,4).value==0);
    dispatch(hwnd,7); dispatch(hwnd,5); dispatch(hwnd,24);
    CHECK(CALL(UpdateWindow,hwnd).value && !CALL(GetQueueStatus,all).value);
    CHECK(CALL(InvalidateRect,hwnd,0,1).value && CALL(GetQueueStatus,0x20).value==0x00200020);
    CHECK(CALL(ValidateRect,hwnd,0).value && !CALL(GetQueueStatus,all).value);
    CHECK(!CALL(GetInputState,0).value);
    CHECK(post(hwnd,0x200,0,10));
    CHECK(!CALL(GetInputState,0).value && CALL(GetQueueStatus,2).value==0x20002);
    CHECK(post(hwnd,0x200,0,11));
    CHECK(CALL(GetQueueStatus,2).value==0x20002 && take(0x200).lp==11);
    CHECK(post(hwnd,0x201,1,42) && post(hwnd,0x100,'X',1));
    CHECK(CALL(GetInputState,0).value && CALL(GetQueueStatus,5).value==0x50005);
    CHECK(!CALL(MsgWaitForMultipleObjectsEx,0,0,0,5,4).value);
    CHECK(CALL(MsgWaitForMultipleObjectsEx,0,0,0,1,0).value==timeout);
    CHECK(take(0x201).lp==42 && take(0x100).wp=='X' && !CALL(GetInputState,0).value);
    CHECK(post(hwnd,16,0,0) && CALL(GetQueueStatus,posted).value==0x01080108);
    CHECK(take(16).hwnd==hwnd && CALL(DestroyWindow,hwnd).value);
    CHECK(CALL(UnregisterClassW,atom,INSTANCE).value);
    CHECK(!CALL(PostQuitMessage,52).value && CALL(GetQueueStatus,8).value==0x80008);
    CHECK(CALL(MsgWaitForMultipleObjectsEx,0,0,0,all,4).value==0);
    CHECK(take(18).wp==52 && !CALL(GetQueueStatus,all).value);
}

static void synchronous_rejection(void) {
    seed();
    u64 atom=CALL(RegisterClassW,CLASS).value;
    CHECK(atom);
    reject_nc=true;
    CHECK(!CREATE(atom,VISIBLE).value && !live_count);
    CHECK(sync_count==2 && notices[0]==0x81 && notices[1]==0x82);
    reject_nc=false;
    reject_create=true;
    CHECK(!CREATE(atom,VISIBLE).value && !live_count);
    CHECK(sync_count==4 && notices[0]==0x81 && notices[1]==1 && notices[2]==2 && notices[3]==0x82);
    reject_create=false;
    CHECK(CALL(GetMessageW,MESSAGE,0,0,0).wait);
    CHECK(CALL(UnregisterClassW,atom,INSTANCE).value);
}
static void pressure(void) {
    seed();
    u64 atom=CALL(RegisterClassW,CLASS).value;
    CHECK(atom);
    u64 id[KWG_WINDOWS];
    for (unsigned i=0;i<KWG_WINDOWS;i++) {
        id[i]=CREATE(atom,0).value; CHECK(id[i]);
        CHECK(sync_count==2);
        CHECK(CALL(SetTimer,id[i],1,100,0).value==1);
    }
    CHECK(!CREATE(atom,0).value && live_count==KWG_WINDOWS);
    CHECK(CALL(PostMessageW,0,0x401,8,9).value);
    CHECK(CALL(PostMessageW,id[1],0x402,88,99).value);
    CHECK(CALL(PeekMessageW,MESSAGE,id[1],0x402,0x402,1).value && read_message().wp==88);
    CHECK(CALL(PeekMessageW,MESSAGE,UINT64_MAX,0,0,1).value && read_message().wp==8);
    CHECK(CALL(GetMessageW,MESSAGE,0,0,0).wait);
    for (unsigned i=0;i<200;i++) CHECK(post(id[0],0x200,0,i));
    CHECK(take(0x200).lp==199 && CALL(GetMessageW,MESSAGE,0,0,0).wait);
    for (unsigned i=0;i<64;i++) CHECK(CALL(PostMessageW,id[1],0x400+i,i,0).value);
    CHECK(CALL(PostMessageW,id[1],0x600,0,0).error==1816);
    CHECK(post(id[1],16,0,0));
    dispatch(id[1],16);
    CHECK(CALL(DestroyWindow,id[1]).value);
    CHECK(sync_count==2 && notices[0]==2 && notices[1]==0x82);
    CHECK(CALL(GetMessageW,MESSAGE,0,0,0).wait);
    u64 next=CREATE(atom,0).value; CHECK(next && next!=id[1]);
    CHECK(!CALL(PostMessageW,id[1],16,0,0).value);
    id[1]=next;
    CHECK(sync_count==2);
    for (unsigned i=0;i<KWG_WINDOWS;i++) {
        CHECK(CALL(DestroyWindow,id[i]).value);
        CHECK(sync_count==2 && notices[0]==2 && notices[1]==0x82);
    }
    CHECK(CALL(UnregisterClassW,atom,INSTANCE).value);
    ticks+=1000;
    CHECK(CALL(GetMessageW,MESSAGE,0,0,0).wait && !live_count);
}
static void message_only(void) {
    /* New process: no prior classes, surfaces or timers. */
    kwu_close(vm); CHECK(kwu_open(vm));
    const u64 parent=UINT64_MAX-2;
    seed();
    CHECK(CALL(GetClassInfoW,INSTANCE,NAME,TEXT).error==1411);
    u64 cls[10];
    GET(CLASS,cls);
    cls[0]=0xffff000000000033ull; /* WNDCLASS.style; garbage ABI padding */
    cls[4]=0x1234; cls[5]=0x2345; cls[6]=0x3456;
    PUT(CLASS,cls);
    u64 atom=CALL(RegisterClassW,CLASS).value;
    CHECK(atom==0xc000);
    CHECK(CALL(GetClassInfoW,INSTANCE+1,atom,TEXT).error==1411);
    CHECK(CALL(GetClassInfoW,INSTANCE,NAME,CODE).error==998);
    CHECK(CALL(GetClassInfoW,INSTANCE,NAME,LIMIT-71).error==998);
    CHECK(CALL(GetClassInfoW,INSTANCE,atom,LIMIT-72).value==atom);
    u64 got[9];
    GET(LIMIT-72,got);
    CHECK(got[0]==0x33 && got[1]==CODE && got[2]==16ull<<32 && got[3]==INSTANCE &&
          got[4]==0x1234 && got[5]==0x2345 && got[6]==0x3456 && !got[7]);
    CHECK(kwin_vm_check(vm,got[8],14,RW) && !kwin_vm_check(vm,got[8],14,KWIN_VM_X));
    CHECK(CALL(GetClassInfoW,INSTANCE,NAME,got[8]).error==87);
    const u16 altered[7]={'a','b','c','d','e','f',0};
    PUT(got[8],altered);
    CHECK(CALL(GetClassInfoW,INSTANCE,NAME,TEXT).value==atom);
    u16 restored[7]; GET(got[8],restored);
    CHECK(!memcmp(restored,u"Signal",14)); /* never trust the mutable guest copy */
    CHECK(CALL(CreateWindowExW,0,atom,0,0,0,0,10,10,0xfffffffd,0,INSTANCE,0).error==50);
    CHECK(CALL(CreateWindowExW,0,atom,0,0,0,0,10,10,parent,1,INSTANCE,0).error==50);
    reject_nc=true;
    CHECK(!CALL(CreateWindowExW,0,atom,0,0,0,0,10,10,parent,0,INSTANCE,0).value && !live_count);
    reject_nc=false;
    reject_create=true;
    CHECK(!CALL(CreateWindowExW,0,atom,0,0,0,0,10,10,parent,0,INSTANCE,0).value && !live_count);
    reject_create=false;
    refuse_create=true; /* every native creation would fail */
    u64 first=CALL(CreateWindowExW,0,atom,TITLE,VISIBLE,0,0,10,10,parent,0,INSTANCE,0).value;
    CHECK(first && !live_count && !find(first));
    u64 parent_copy; GET(creation_address+24,parent_copy); CHECK(parent_copy==parent);
    CHECK(CALL(GetClassWord,first,-32).value==atom &&
          CALL(GetClassLongPtrW,first,-32).value==atom &&
          CALL(GetClassLongPtrW,first,-26).value==0x33 &&
          CALL(GetClassLongPtrW,first,-24).value==CODE &&
          CALL(GetClassLongPtrW,first,-14).value==0x1234 &&
          CALL(GetClassLongPtrW,first,-12).value==0x2345 &&
          CALL(GetClassLongPtrW,first,-10).value==0x3456 &&
          CALL(GetClassLongPtrW,first,-18).value==16 &&
          CALL(GetClassLongPtrW,first,-16).value==INSTANCE);
    CHECK(CALL(GetClassWord,first,-24).error==1413 && CALL(GetClassLongPtrW,first,-1).error==1413);
    CHECK(CALL(GetWindowLongPtrW,first,-8).value==parent && !(CALL(GetWindowLongW,first,-16).value&VISIBLE));
    CHECK(!CALL(ShowWindow,first,1).value && !CALL(IsWindowVisible,first).value && !live_count);
    CHECK(!post(first,5,0,0) && !post(first,7,0,0) && !post(first,0x201,0,0));
    CHECK(!CALL(GetFocus,0).value && !CALL(PeekMessageW,MESSAGE,0,0,0,1).value);
    CHECK(CALL(GetDC,first).error==50 && CALL(BeginPaint,first,PAINT).error==50 &&
          CALL(MoveWindow,first,0,0,32,32,1).error==50);
    CHECK(CALL(SetWindowTextW,first,NAME).value && CALL(GetWindowTextLengthW,first).value==6);
    CHECK(!CALL(FindWindowW,atom,NAME).value && CALL(FindWindowExW,parent,0,atom,NAME).value==first);
    u64 second=CALL(CreateWindowExW,0,atom,NAME,0,0,0,0,0,parent,0,INSTANCE,0).value;
    CHECK(second && second!=first && !live_count);
    CHECK(CALL(FindWindowExW,0,0,atom,0).value==second);
    CHECK(CALL(FindWindowExW,parent,second,atom,0).value==first);
    CHECK(!CALL(FindWindowExW,parent,first,atom,0).value);
    CHECK(CALL(FindWindowExW,0,second,atom,0).error==1400);
    CHECK(CALL(PostMessageW,first,0x8123,0xabcdef0123456789ull,0x7654).value);
    CHECK(!CALL(PeekMessageW,MESSAGE,second,0,0,1).value);
    CHECK(CALL(PeekMessageW,MESSAGE,first,0,0,0).value && read_message().hwnd==first);
    kwu_result m=dispatch(first,0x8123);
    CHECK(m.wp==0xabcdef0123456789ull && m.lp==0x7654);
    CHECK(CALL(SetTimer,first,11,10,0).value==11 && CALL(PostMessageW,first,0x8123,0,0).value);
    CHECK(CALL(DestroyWindow,first).value && !live_count);
    CHECK(!CALL(IsWindow,first).value && CALL(GetClassWord,first,-32).error==1400);
    ticks+=100;
    CHECK(!CALL(PeekMessageW,MESSAGE,0,0,0,1).value);
    CHECK(CALL(DestroyWindow,second).value && !live_count);
    CHECK(CALL(UnregisterClassW,atom,INSTANCE).value);
    CHECK(CALL(GetClassInfoW,INSTANCE,atom,CLASS).error==1411);
    refuse_create=false;
}
static void malformed_inputs(void) {
    seed();
    u64 atom=CALL(RegisterClassW,CLASS).value;
    u64 id=CREATE(atom,0).value;
    CHECK(id);
    CHECK(sync_count==2);
    static const u64 edges[]={0,1,0xffff,0x10000,CODE-1,CODE,DATA,DATA+1,LIMIT-1,
        LIMIT-2,LIMIT-15,LIMIT-47,LIMIT-71,LIMIT-72,LIMIT,KWU_SCRATCH_VA,
        (1ull<<47)-1,1ull<<47,UINT64_MAX-8,UINT64_MAX};
    for (size_t i=0;i<sizeof(edges)/sizeof(edges[0]);i++) {
        u64 p=edges[i];
        kwu_result r=CALL(GetMessageW,p,0,0,0);
        CHECK(r.wait==kwin_vm_check(vm,p,48,RW));
        CHECK((CALL(GetClientRect,id,p).value!=0)==kwin_vm_check(vm,p,16,RW));
        CHECK(!CALL(DispatchMessageW,p).proc);
        CHECK(!CALL(TranslateMessage,p).proc);
        CHECK(!CALL(RegisterClassW,p).value);
        CHECK(!CALL(EndPaint,id,p).value);
    }
    /* Exercise every active selector with deterministic extreme input.
     * No generated action may yield a callback to non-executable storage. */
    u64 state=0x40b01fee1337ull;
    for (unsigned n=0;n<20000;n++) {
        u64 a[12];
        for (u32 j=0;j<12;j++) {
            state^=state<<13;state^=state>>7;state^=state<<17;
            a[j]=(state&1) ? state : edges[(state>>1)%(sizeof(edges)/sizeof(edges[0]))];
        }
        if (n%3 == 0) a[0]=id;
        call(KWU_BASE+n%(KWU_END-KWU_BASE),a);
    }
}
int main(void) {
    startup();
    lifecycle();
    properties_timers();
    synchronous_rejection();
    pressure();
    rectangles();
    displays();
    names();
    queue_waits();
    message_only();
    malformed_inputs();
    kwu_close(vm);
    CHECK(!post && !bound && !live_count);
    CHECK(kwu_open(vm));
    CHECK(CALL(GetMessageW,MESSAGE,0,0,0).wait);
    CHECK(CALL(GetFocus,0).value==0);
    seed(); CHECK(CALL(RegisterWindowMessageW,NAME).value==0xc000);
    kwu_close(vm);
    kwin_vm_destroy(vm);
    CHECK(!allocs);
    printf("USER32 PASS: %lu checks, %u exports, %u host polls; 20000 deterministic malformed calls\n",
           checks, KWU_END-KWU_BASE, polls);
    return 0;
}
