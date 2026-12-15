/* Host checks use the production Kamen graphics, desktop damage paths,
 * input dispatch, font assets and checked guest page copies. No native
 * execution of the Windows app here; that is the separate QEMU gate. */
#include "win_gdi_private.h"
#include <stdio.h>
#include <stdlib.h>

static unsigned checks;
#define CHECK(test) do { ++checks; if (!(test)) { fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #test); exit(1); } } while (0)
#define PG KWIN_VM_PAGE_SIZE
#define BASE 0x100000ULL
#define RO (BASE+2*PG)
static kwin_vm *vm;
u64 kwin_vm_test_cr3,kwin_vm_test_cr4,kwin_vm_test_efer;
bool kwin_vm_test_nx=true;
static _Alignas(4096) u64 kernel_root[512];
static bool fail_next;
static unsigned allocs;
u64 virt_to_phys(void *p) { return (u64)(uintptr_t)p; }
void *phys_to_virt(u64 p) { return (void *)(uintptr_t)p; }
void *kmalloc_try(size_t n) {
    if (fail_next) { fail_next=false; return NULL; }
    void *p=malloc(n);
    if (!p) abort();
    ++allocs; return p;
}
void *kmalloc(size_t n) { void *p=kmalloc_try(n); if (!p) abort(); return p; }
void kfree(void *p) { if (p) { --allocs; free(p); } }
void klog(const char *fmt,...) { (void)fmt; abort(); }
void panic(const char *fmt,...) { (void)fmt; abort(); }
static int dx,dy,btn,wheel;
static kev_t key;
static u64 ticks;
u8 kbd_mods;
u64 time_ms(void) { return ticks; }
void sys_pump(void) { ticks+=8; }
bool kbd_get(kev_t *k) { if (!key.code) return false; *k=key; key=(kev_t){0}; return true; }
void mouse_get(int *x,int *y,int *fx,int *fy,int *buttons,int *z) {
    *x=dx; *y=dy; *fx=*fy=0; *z=wheel; *buttons=btn;
    dx=dy=wheel=0;
}
config_t cfg={
    .workspaces=2,.mouse_speed=10,.border_w=3,.title_h=24,.font_size=14,.cursor_scale=1,
    .base_bg=0xffffff,.win_bg=0x9caabb,.title1=0x123456,.title2=0x213456,
    .desk1=0x050505,.desk2=0x050505,.title_fg=0xffffff,.accent=0x3366cc
};
void notify(const char *text) { (void)text; }
int panel_h(int which) { return 0; }
void panel_draw(void) {}
void panel_tick(void) {}
void panel_damage(void) {}
void panel_menu(int which) {}
bool panel_mouse(int type,int b) { return false; }
void desktop_draw(void) {}
void desktop_mouse(int type,int b,int clicks) {}
void menu_draw(void) {}
void menu_key(u16 k) {}
void menu_close(void) {}
bool menu_active(void) { return false; }
bool menu_mouse(int type,int b) { return false; }
void menu_win_closed(int id) {}
void menu_popup(int x,int y,const mitem_t *items,int n,menu_cb cb,void *ctx) {}
void app_launch(int app,const char *arg) {}
void *vfs_read_all(const char *p,u32 *len) { return NULL; }
int vfs_write_all(const char *p,const void *d,u32 n) { return -1; }
int vfs_mkdir(const char *p) { return -1; }
const char *ffs_strerror(int err) { return "test"; }
u64 clock_epoch(void) { return 0; }
void epoch_to_date(u64 t,struct datetime *d) { *d=(struct datetime){0}; }

typedef struct { u64 hwnd; u32 msg; u64 wp,lp; } event;
static event events[256];
static int count;
static bool full;
static bool post(u64 h,u32 msg,u64 wp,u64 lp) {
    if (full || count==ARRAY_LEN(events)) return false;
    events[count++]=(event){h,msg,wp,lp};
    return true;
}
static void initialize(void) {
    static u32 frame[640*480];
    screen=(surf_t){frame,640,480,{0,0,640,480}};
    wm_init();
    kwin_vm_test_cr3=virt_to_phys(kernel_root);
    kwin_vm_test_efer=0x501;
    vm=kwin_vm_create();
    CHECK(vm);
    CHECK(kwin_vm_map(vm,BASE,PG,KWIN_VM_R|KWIN_VM_W,NULL,0));
    CHECK(kwin_vm_map(vm,BASE+PG,PG,KWIN_VM_R|KWIN_VM_W,NULL,0));
    CHECK(kwin_vm_map(vm,RO,PG,KWIN_VM_R,NULL,0));
    CHECK(kwg_map_bitmap_pool(vm));
    CHECK(kwin_vm_seal(vm));
    kwg_bind(post); kwg_bind_vm(vm);
}
static u32 last_error;
static u64 call(u32 op,const u64 a[13]) {
    kwu_result r;
    CHECK(kwg_call(vm,op,a,&r));
    CHECK(!r.proc && !r.wait);
    last_error=r.error;
    return r.value;
}
#define G(op,...) call(KWG_##op,(u64[13]){__VA_ARGS__})
static void rect(i32 l,i32 t,i32 r,i32 b) {
    i32 v[4]={l,t,r,b};
    CHECK(kwin_vm_write(vm,BASE,v,sizeof v));
}
static u32 pixel(int x,int y) { return screen.px[(size_t)y*screen.w+x]; }
static bool saw(unsigned msg,u64 hwnd) {
    for (int i=0;i<count;++i) if (events[i].msg==msg && events[i].hwnd==hwnd) return true;
    return false;
}
static void input_tests(void) {
    CHECK(!kwg_create(0,NULL,1,1,100,100));
    CHECK(!kwg_begin(0));
    CHECK(kwg_create(123,(u16[]){'A',0},INT32_MIN,INT32_MIN,480,280));
    CHECK(!kwg_create(123,NULL,1,1,200,200));
    CHECK(!wm_count());
    CHECK(kwg_show(123,true));
    kwg_poll();
    CHECK(saw(7,123) && saw(5,123) && wm_count()==1);
    win_t *w=wm_focus();
    CHECK(w && w->r.w==480 && w->r.h==280 && w->r.x==80 && w->r.y==112);
    CHECK(kwg_title(123,(u16[]){'K',0x0430,0x043c,0x0435,0x043d,0xd83d,0xde00,0}));
    CHECK(!strcmp(w->title,"Kамен?"));
    int x,y;
    kwg_client(0,&x,&y); CHECK(x==640 && y==480);
    kwg_client(123,&x,&y); CHECK(x==480 && y==280);
    kwg_client(0xdead,&x,&y); CHECK(!x && !y);
    count=0; btn=1; kwg_poll();
    CHECK(count==1 && events[0].msg==0x201 && events[0].hwnd==123 && events[0].wp==1 &&
          events[0].lp==(240u|(128u<<16)));
    count=0; btn=0; kwg_poll();
    CHECK(count==1 && events[0].msg==0x202 && !events[0].wp);
    count=0; btn=2; kwg_poll(); btn=0; kwg_poll();
    CHECK(count==2 && events[0].msg==0x204 && events[1].msg==0x205);
    count=0; btn=4; kwg_poll(); btn=0; kwg_poll();
    CHECK(count==2 && events[0].msg==0x207 && events[0].wp==16 && events[1].msg==0x208);
    count=0; wheel=-1; kwg_poll();
    CHECK(count==1 && events[0].msg==0x20a && (i16)(events[0].wp>>16)==-120 &&
          events[0].lp==(320u|(240u<<16)));
    count=0; key=(kev_t){'a',0,1}; kwg_poll();
    CHECK(count==2 && events[0].msg==0x100 && events[0].wp=='A' &&
          events[1].msg==0x102 && events[1].wp=='a');
    count=0; key=(kev_t){'\n',0,1}; kwg_poll();
    CHECK(count==2 && events[0].wp==13 && events[1].wp==13);
    count=0; key=(kev_t){0x044f,0,1}; kwg_poll();
    CHECK(count==2 && events[0].wp==0xe7 && events[1].wp==0x044f);
    count=0; key=(kev_t){K_UP,0,1}; kwg_poll();
    CHECK(count==1 && events[0].wp==0x26);
    count=0; key=(kev_t){K_F4,MOD_ALT,1}; kwg_poll();
    CHECK(count==1 && events[0].msg==16 && wm_valid(w));
    count=0; full=true; wm_request_close(w); kwg_poll();
    CHECK(!count && wm_valid(w));
    full=false; kwg_poll(); kwg_poll();
    CHECK(count==1 && events[0].msg==16 && wm_valid(w));
    count=0; win_minimize(w); kwg_poll();
    CHECK(!wm_focus() && saw(8,123) && saw(5,123));
    count=0; wm_activate(w); kwg_poll();
    CHECK(wm_focus()==w && saw(7,123) && saw(5,123));
}
static void draw_tests(void) {
    u64 dc=kwg_begin(123), dc2=kwg_begin(123);
    CHECK(dc && dc2 && dc!=dc2);
    CHECK(!kwg_end(99,dc));
    CHECK(!kwg_clip(99,dc,2,2,4,4));
    u64 brush=G(CreateSolidBrush,0x55beff);
    CHECK(brush && !last_error);
    CHECK(G(GetObjectType,brush)==2 && G(GetObjectType,dc)==3);
    rect(24,78,456,196);
    CHECK(G(FillRect,dc,BASE,brush));
    CHECK(G(GetPixel,dc,24,78)==0x55beff);
    CHECK(G(GetPixel,dc,455,195)==0x55beff);
    CHECK(G(GetPixel,dc,456,195)==0xffffff);
    CHECK(G(GetPixel,dc,-1,195)==0xffffffff && last_error);
    CHECK(G(GetPixel,dc,24,196)==0xffffff);
    kwg_poll(); win_t *w=wm_focus();
    CHECK(pixel(w->r.x+24,w->r.y+78)==0xffffbe55);
    CHECK(pixel(w->r.x+456,w->r.y+195)==0xffffffff);
    count=0; dx=10; kwg_poll();
    CHECK(saw(0x200,123) && pixel(w->r.x+24,w->r.y+78)==0xffffbe55);
    rect(INT32_MIN,INT32_MIN,INT32_MAX,INT32_MAX);
    CHECK(kwg_clip(123,dc2,3,7,9,10));
    CHECK(G(FillRect,dc2,BASE,brush));
    CHECK(G(GetPixel,dc2,2,7)==0xffffffff);
    CHECK(G(GetPixel,dc,2,7)==0xffffff);
    CHECK(G(GetPixel,dc,8,9)==0x55beff);
    CHECK(G(GetPixel,dc,9,9)==0xffffff);
    CHECK(!G(SetPixelV,dc2,1,1,0xabcdef));
    CHECK(G(SetPixelV,dc,1,1,0xabcdef));
    CHECK(G(GetPixel,dc,1,1)==0xabcdef);
    CHECK(G(GetPixel,dc2,1,1)==0xffffffff);
    CHECK(G(InvertRect,dc2,BASE));
    CHECK(G(GetPixel,dc,8,9)==(0xffffffu^0x55beffu));
    CHECK(G(SetPixel,dc,8,9,0x102030)==0x102030);
    CHECK(G(FrameRect,dc,BASE,brush));
    CHECK(G(GetPixel,dc,0,0)==0xffffff);
    CHECK(G(MoveToEx,dc,1,2,BASE+44));
    CHECK(!G(MoveToEx,dc,22,44,RO));
    CHECK(G(GetCurrentPositionEx,dc,BASE+68));
    i32 pos[2]; CHECK(kwin_vm_read(vm,pos,BASE+68,sizeof pos));
    CHECK(pos[0]==1 && pos[1]==2);
    CHECK(G(LineTo,dc,4,2));
    CHECK(G(GetPixel,dc,3,2)==0);
    CHECK(G(GetPixel,dc,4,2)==0xffffff);
    CHECK(!G(LineTo,dc,INT32_MAX,INT32_MIN));
    CHECK(!G(MoveToEx,dc,INT32_MIN,INT32_MIN,0));
    u64 pen=G(CreatePen,0,1,0x020304);
    CHECK(pen && G(GetObjectType,pen)==1);
    u64 first_pen=G(SelectObject,dc,pen);
    CHECK(first_pen && G(GetCurrentObject,dc,1)==pen);
    CHECK(!G(DeleteObject,pen));
    CHECK(!G(CreatePen,1,3,0));
    u64 first_brush=G(SelectObject,dc,brush);
    CHECK(first_brush && G(GetCurrentObject,dc,2)==brush);
    CHECK(!G(DeleteObject,brush));
    CHECK(G(Rectangle,dc,4,12,16,24));
    CHECK(G(GetPixel,dc,4,12)==0x020304);
    CHECK(G(GetPixel,dc,5,13)==0x55beff);
    CHECK(G(GetPixel,dc,16,24)==0xffffff);
    CHECK(G(SelectObject,dc,first_pen)==pen);
    CHECK(G(SelectObject,dc,first_brush)==brush);
    CHECK(G(DeleteObject,pen) && G(DeleteObject,brush));
    CHECK(!G(FillRect,dc,BASE,brush));
    CHECK(!G(DeleteObject,brush));
    CHECK(!G(GetStockObject,15));
    CHECK(G(GetStockObject,16));
    CHECK(!G(SelectObject,dc,6));
    CHECK(G(GetSysColor,5)==0xffffff);
    CHECK(G(GetSysColor,13)==0xcc6633);
    u64 sys=G(GetSysColorBrush,13);
    CHECK(sys && G(GetObjectType,sys)==2 && G(FillRect,dc2,BASE,sys));
    CHECK(G(GetPixel,dc,8,9)==0xcc6633);
    CHECK(G(FillRect,dc2,BASE,6) && G(GetPixel,dc,8,9)==0xffffff);
    CHECK(G(GetDeviceCaps,dc,8)==640 && G(GetDeviceCaps,dc,10)==480);
    CHECK(G(GetDeviceCaps,dc,88)==96 && G(GetDeviceCaps,dc,12)==32);
    CHECK(G(SetDCBrushColor,dc,0xbbeeff)==0xffffff && G(GetDCBrushColor,dc)==0xbbeeff);
    CHECK(G(SetDCPenColor,dc,0x0088ff)==0 && G(GetDCPenColor,dc)==0x0088ff);
    u64 dcpen=G(GetStockObject,19),dcbrush=G(GetStockObject,18);
    CHECK(G(SelectObject,dc,dcpen) && G(SelectObject,dc,dcbrush));
    CHECK(G(Rectangle,dc,4,12,16,24));
    CHECK(G(GetPixel,dc,4,12)==0x0088ff && G(GetPixel,dc,5,13)==0xbbeeff);
    CHECK(kwg_end(123,dc2) && kwg_end(123,dc) && !kwg_end(123,dc));
    CHECK(G(GetPixel,dc,5,13)==0xffffffff && last_error);
}
static void text_tests(void) {
    u64 dc=kwg_begin(123);
    CHECK(dc && G(GetBkMode,dc)==2 && G(SetBkMode,dc,1)==2 && G(GetBkMode,dc)==1);
    CHECK(!G(SetBkMode,dc,0) && G(GetBkMode,dc)==1);
    CHECK(G(SetTextColor,dc,0x805020)==0 && G(GetTextColor,dc)==0x805020);
    CHECK(G(SetBkColor,dc,0x123456)==0xffffff && G(GetBkColor,dc)==0x123456);
    CHECK(G(SetTextColor,dc,0xff123456)==0xffffffff);
    u16 label[]={'H','e','l','l','o',' ',0x41c,0x438,0x440,0xd810,0xdc00,0};
    u64 p=BASE+PG-6;
    CHECK(kwin_vm_write(vm,p,label,sizeof label));
    CHECK(G(TextOutW,dc,40,118,p,11));
    CHECK(G(GetTextExtentPoint32W,dc,p,11,BASE+20));
    i32 small[2],big[2],rc[4];
    CHECK(kwin_vm_read(vm,small,BASE+20,sizeof small));
    CHECK(small[0]>25 && small[1]>5);
    i32 lf[23]={-24,0,0,0,700};
    CHECK(kwin_vm_write(vm,BASE+32,lf,sizeof lf));
    u64 font=G(CreateFontIndirectW,BASE+32);
    CHECK(font && G(GetObjectType,font)==6);
    u64 original=G(SelectObject,dc,font);
    CHECK(original && !G(DeleteObject,font));
    CHECK(G(GetTextExtentPoint32W,dc,p,11,BASE+20));
    CHECK(kwin_vm_read(vm,big,BASE+20,sizeof big));
    CHECK(big[0]>small[0] && big[1]>small[1]);
    rect(4,8,200,80);
    CHECK(G(DrawTextW,dc,p,-1,BASE,0x420)==(u32)big[1]);
    CHECK(kwin_vm_read(vm,rc,BASE,sizeof rc));
    CHECK(rc[2]==4+big[0] && rc[3]==8+big[1]);
    CHECK(G(DrawTextW,dc,p,11,BASE,0x25)==(u32)big[1]);
    CHECK(G(SelectObject,dc,original)==font && G(DeleteObject,font));
    CHECK(!G(CreateFontIndirectW,RO+PG-2));
    CHECK(!G(GetTextExtentPoint32W,dc,p,11,RO));
    CHECK(!G(DrawTextW,dc,p,-1,RO,0x420));
    CHECK(!G(DrawTextW,dc,p,-1,BASE,0x10000));
    CHECK(!G(TextOutW,dc,0,0,p,1025));
    CHECK(!G(TextOutW,dc,0,0,p,-1));
    CHECK(!G(TextOutW,dc,0,0,RO+PG-1,1));
    CHECK(G(TextOutW,dc,0,0,RO+PG-2,1));
    CHECK(!G(TextOutW,dc,0,0,UINT64_MAX,1));
    CHECK(!G(DrawTextW,dc,UINT64_MAX,-1,BASE,0x20));
    CHECK(!G(TextOutW,dc,INT32_MIN,0,p,11));
    CHECK(!G(TextOutW,dc,INT32_MAX,0,p,11));
    CHECK(G(TextOutW,dc,-20,-2,p,11));
    rect(0,0,38,100);
    CHECK(G(DrawTextW,dc,p,-1,BASE,16)>=(u32)small[1]*2);
    u16 lines[]={'a','\n','b','\r','\n','c',' ',' ',' ','d',0};
    CHECK(kwin_vm_write(vm,p,lines,sizeof lines));
    CHECK(G(DrawTextW,dc,p,-1,BASE,0)>=(u32)small[1]*3);
    CHECK(G(DrawTextW,dc,p,-1,BASE,0x20)==(u32)small[1]);
    CHECK(G(SetBkMode,dc,2)==1);
    CHECK(G(TextOutW,dc,24,208,p,2));
    CHECK(kwg_end(123,dc));
    kwg_poll();
    win_t *w=wm_focus();
    int ink=0;
    for (int y=118;y<118+small[1];++y) for (int x=40;x<40+small[0];++x)
        if (pixel(w->r.x+x,w->r.y+y)!=0xffffbe55) ++ink;
    CHECK(ink>30 && ink<small[0]*small[1]);
}
static void state_tests(void) {
    u64 dc=kwg_begin(123),r=G(CreateRectRgn,4,5,13,16),tmp=G(CreateRectRgn,0,0,0,0);
    CHECK(dc && r && tmp && G(GetObjectType,r)==8);
    CHECK(G(GetClipRgn,dc,tmp)==0 && !last_error);
    CHECK(!G(CreateRectRgn,INT32_MIN,0,0,0));
    CHECK(G(GetRegionData,tmp,0,0)==32 && G(GetRegionData,r,0,0)==48);
    CHECK(G(GetRegionData,r,48,BASE)==48);
    CHECK(!G(GetRegionData,r,47,BASE) && !G(GetRegionData,r,48,RO-32));
    u64 clone=G(ExtCreateRegion,0,48,BASE);
    CHECK(clone && !G(ExtCreateRegion,0,32,BASE) && !G(ExtCreateRegion,1,48,BASE));
    CHECK(!G(OffsetRgn,r,INT32_MIN,INT32_MAX));
    CHECK(G(OffsetRgn,r,2,2)==2 && G(GetRgnBox,r,BASE)==2);
    i32 rc[4];
    CHECK(kwin_vm_read(vm,rc,BASE,sizeof rc) && rc[0]==6 && rc[1]==7 && rc[2]==15 && rc[3]==18);
    CHECK(kwg_clip(123,dc,2,2,22,22));
    CHECK(G(SelectClipRgn,dc,r)==2 && G(DeleteObject,r));
    CHECK(G(GetClipRgn,dc,tmp)==1 && G(GetRgnBox,tmp,BASE)==2);
    CHECK(G(SaveDC,dc)==1);
    CHECK(G(ExtSelectClipRgn,dc,clone,1)==2 && G(DeleteObject,clone));
    CHECK(G(GetClipBox,dc,BASE)==2 && kwin_vm_read(vm,rc,BASE,sizeof rc));
    CHECK(rc[0]==6 && rc[1]==7 && rc[2]==13 && rc[3]==16);
    CHECK(G(SaveDC,dc)==2 && G(IntersectClipRect,dc,13,7,30,30)==1);
    CHECK(!G(SetPixelV,dc,6,7,0));
    CHECK(!G(RestoreDC,dc,INT32_MIN) && !G(RestoreDC,dc,0) && !G(RestoreDC,dc,3));
    CHECK(G(RestoreDC,dc,-1) && G(SetPixelV,dc,6,7,0));
    CHECK(!G(SetPixelV,dc,14,8,0) && G(RestoreDC,dc,1) && G(SetPixelV,dc,14,8,0));
    CHECK(!G(RestoreDC,dc,-1) && !G(ExtSelectClipRgn,dc,tmp,4));
    CHECK(G(SelectClipRgn,dc,0)==2 && !G(GetClipRgn,dc,tmp) && !last_error);
    CHECK(!G(SetPixelV,dc,22,22,0)); /* cannot widen the immutable paint area */
    CHECK(G(DeleteObject,tmp) && !G(GetRgnBox,tmp,BASE));
    for (int i=1;i<=16;i++) CHECK(G(SaveDC,dc)==(u32)i);
    CHECK(!G(SaveDC,dc) && G(RestoreDC,dc,-16) && !G(RestoreDC,dc,1));
    u64 brush=G(CreateSolidBrush,0x778899),old=G(SelectObject,dc,brush);
    CHECK(G(SaveDC,dc)==1 && G(SelectObject,dc,old)==brush && !G(DeleteObject,brush));
    CHECK(G(GetObjectW,brush,0,0)==16 && G(GetObjectW,brush,16,BASE)==16);
    CHECK(kwin_vm_read(vm,rc,BASE,sizeof rc) && !rc[0] && rc[1]==0x778899 && !rc[2] && !rc[3]);
    CHECK(!G(GetObjectW,brush,15,BASE) && !G(GetObjectW,brush,16,RO));
    CHECK(G(RestoreDC,dc,1) && G(GetCurrentObject,dc,2)==brush);
    CHECK(kwg_end(123,dc) && G(DeleteObject,brush));
}

static void bitmap_tests(void) {
    u64 dc=G(CreateCompatibleDC,0),other=G(CreateCompatibleDC,0);
    CHECK(dc && other);
    /* 3x2 BI_RGB tests DWORD-aligned padding and scan orientation. */
    u32 hdr[10]={40,3,(u32)-2,(32u<<16)|1};
    u32 px[6]={0xff123456,0xffedcba9,0xff010203,0xffaa9900,0xffbadbee,0xff004488};
    CHECK(kwin_vm_write(vm,BASE,hdr,40) && kwin_vm_write(vm,BASE+64,px,sizeof px));
    u64 dib=G(CreateDIBSection,dc,BASE,0,BASE+56,0,0);
    u64 ptr;
    CHECK(dib && kwin_vm_read(vm,&ptr,BASE+56,8) && ptr==KWG_DIB_BASE);
    CHECK(kwin_vm_write(vm,ptr,px,sizeof px));
    CHECK(G(GetObjectW,dib,32,BASE+128)==32 && G(GetObjectW,dib,104,BASE+128)==104);
    u32 info[26];
    CHECK(kwin_vm_read(vm,info,BASE+128,104));
    CHECK(!info[0] && info[1]==3 && info[2]==2 && info[3]==12 && info[4]==hdr[3]);
    CHECK(!info[5] && info[6]==ptr && !info[7] && info[8]==40 && info[10]==(u32)-2);
    for (int i=18;i<26;i++) CHECK(!info[i]);
    CHECK(!G(GetObjectW,dib,104,RO-100));
    u64 old=G(SelectObject,dc,dib);
    CHECK(old && G(GetPixel,dc,0,0)==0x563412 && G(GetPixel,dc,2,1)==0x884400);
    CHECK(G(SaveDC,dc)==1 && G(SelectObject,dc,old)==dib);
    CHECK(!G(SelectObject,other,dib) && !G(DeleteObject,dib));
    CHECK(!G(GetDIBits,other,dib,0,2,BASE+200,BASE,0));
    CHECK(G(RestoreDC,dc,1) && G(SelectObject,dc,old)==dib);
    u32 empty[10]={40};
    CHECK(kwin_vm_write(vm,BASE,empty,40) && G(GetDIBits,dc,dib,0,0,0,BASE,0));
    CHECK(kwin_vm_read(vm,info,BASE,40));
    CHECK(info[1]==3 && info[2]==2 && info[3]==hdr[3] && info[5]==24);
    CHECK(G(GetDIBits,dc,dib,0,4,BASE+PG-7,BASE,0)==2);
    CHECK(kwin_vm_read(vm,info,BASE+PG-7,24) && info[0]==px[3] && info[5]==px[2]);
    CHECK(!G(GetDIBits,dc,dib,0,2,BASE+16,BASE,0));
    CHECK(!G(GetDIBits,dc,dib,0,2,RO-23,BASE,0));
    CHECK(!G(GetDIBits,dc,dib,0,2,BASE+200,RO,0));
    CHECK(!G(GetDIBits,dc,dib,0,2,BASE+200,BASE,1));
    CHECK(!G(GetDIBits,dc,dib,UINT32_MAX,1,BASE+200,BASE,0));
    CHECK(kwin_vm_write(vm,BASE,hdr,40));
    CHECK(G(GetDIBits,dc,dib,1,1,BASE+200,BASE,0)==1);
    CHECK(kwin_vm_read(vm,info,BASE+200,12) && info[0]==px[3] && info[2]==px[5]);
    hdr[3]=(24u<<16)|1;
    CHECK(kwin_vm_write(vm,BASE,hdr,40));
    fail_next=true;
    CHECK(!G(GetDIBits,dc,dib,0,2,BASE+200,BASE,0));
    CHECK(G(GetDIBits,dc,dib,0,2,BASE+200,BASE,0)==2);
    u8 rgb[24];
    CHECK(kwin_vm_read(vm,rgb,BASE+200,24));
    CHECK(rgb[0]==0x56 && rgb[1]==0x34 && rgb[2]==0x12 && rgb[8]==1 && !rgb[9] &&
          !rgb[10] && !rgb[11] && rgb[14]==0xaa && !rgb[23]);
    u64 ddb=G(CreateDIBitmap,dc,BASE,4,BASE+200,BASE,0);
    CHECK(ddb && G(GetObjectW,ddb,104,BASE+256)==32);
    CHECK(kwin_vm_read(vm,info,BASE+256,32) && !info[6] && !info[7]);
    CHECK(G(SelectObject,dc,ddb)==old && G(GetPixel,dc,0,0)==0x563412);
    CHECK(G(SelectObject,dc,old)==ddb && G(DeleteObject,ddb));
    CHECK(!G(CreateDIBitmap,dc,BASE,4,RO+PG-20,BASE,0));
    u64 raw=G(CreateBitmap,3,2,1,32,BASE+64);
    CHECK(raw && G(SelectObject,other,raw)==old && G(GetPixel,other,2,1)==0x884400);
    CHECK(!G(CreateBitmap,INT32_MIN,2,1,32,0) && !G(CreateBitmap,3,2,1,24,0));
    CHECK(!G(CreateBitmap,3,2,1,32,RO+PG-1));
    CHECK(G(DeleteDC,other) && G(DeleteObject,raw) && G(DeleteObject,dib) && G(DeleteDC,dc));
}

static void raster_tests(void) {
    u64 dc=kwg_begin(123);
    CHECK(dc);
    u32 metrics[16]={0},ansi[14]={0};
    CHECK(G(GetTextMetricsW,dc,BASE+PG-55) && kwin_vm_read(vm,metrics,BASE+PG-55,60));
    CHECK(G(GetTextMetricsA,dc,BASE) && kwin_vm_read(vm,ansi,BASE,56));
    CHECK(metrics[0]==metrics[1]+metrics[2] && metrics[0]>9 && metrics[7]==400);
    CHECK(metrics[5]<=metrics[6] && metrics[9]==96 && !memcmp(metrics,ansi,44));
    CHECK(!G(GetTextMetricsW,dc,RO-58) && !G(GetTextMetricsA,dc,UINT64_MAX));
    u64 font=G(GetCurrentObject,dc,6);
    CHECK(G(GetObjectW,font,0,0)==92 && G(GetObjectW,font,92,BASE)==92);
    u16 txt[5]={'w',0x416,0x20ac,'i',0x4e2d},ids[5]={0};
    CHECK(kwin_vm_write(vm,BASE+256,txt,10));
    CHECK(G(GetGlyphIndicesW,dc,BASE+256,5,BASE+272,1)==5);
    CHECK(kwin_vm_read(vm,ids,BASE+272,10) && ids[4]==0xffff);
    for (int i=0;i<4;i++) CHECK(ids[i]>0 && font_codepoint(ids[i])==txt[i]);
    CHECK(G(GetGlyphIndicesW,dc,BASE+256,5,BASE+272,0)==5);
    CHECK(kwin_vm_read(vm,ids,BASE+272,10) && ids[4]==font_index('?'));
    CHECK(G(GetGlyphIndicesW,dc,BASE+256,5,RO-2,1)==UINT32_MAX);
    CHECK(G(GetGlyphIndicesW,dc,BASE+256,1025,BASE,1)==UINT32_MAX);
    CHECK(G(GetGlyphIndicesW,dc,BASE+256,5,BASE,2)==UINT32_MAX);
    CHECK(G(GetGlyphIndicesW,0,BASE,1,BASE,1)==UINT32_MAX);
    u32 bytes=(u32)G(GetFontUnicodeRanges,dc,0);
    CHECK(bytes>16 && bytes<512 && G(GetFontUnicodeRanges,dc,BASE+512)==bytes);
    u32 ranges[128]={0};
    CHECK(kwin_vm_read(vm,ranges,BASE+512,bytes) && ranges[0]==bytes && !ranges[1]);
    CHECK(ranges[2]==328 && ranges[3]*4+16==bytes);
    unsigned total=0,prior=0;
    for (u32 j=0;j<ranges[3];j++) {
        unsigned low=ranges[4+j]&0xffff,n=ranges[4+j]>>16;
        CHECK(n && low>prior);
        for (u32 cp=low;cp<low+n;cp++) CHECK(font_index((int)cp));
        prior=low+n; total+=n;
    }
    CHECK(total==ranges[2] && !G(GetFontUnicodeRanges,dc,RO-8));
    CHECK(G(GetCharWidth32A,dc,'i','w',BASE+512));
    CHECK(kwin_vm_read(vm,ranges,BASE+512,60));
    CHECK(ranges[0]<ranges[14] && G(GetTextExtentPoint32W,dc,BASE+256,1,BASE));
    u32 size[2]; CHECK(kwin_vm_read(vm,size,BASE,8) && size[0]==ranges[14]);
    CHECK(!G(GetCharWidth32A,dc,2,1,BASE) && !G(GetCharWidth32A,dc,0,256,BASE));
    CHECK(!G(GetCharWidth32A,dc,'i','w',RO-56));
    u32 transform[4]={0x10000,0,0,0x10000};
    CHECK(kwin_vm_write(vm,BASE+96,transform,16));
    CHECK(G(GetGlyphOutlineW,dc,'w',0,BASE,0,0,BASE+96)==0 && !last_error);
    CHECK(kwin_vm_read(vm,metrics,BASE,20) && metrics[0] && metrics[1] && metrics[4]==size[0]);
    u32 gray=(u32)G(GetGlyphOutlineW,dc,'w',6,BASE,0,0,BASE+96);
    CHECK(gray==((metrics[0]+3)&~3u)*metrics[1] && gray>0 && gray<512);
    CHECK(G(GetGlyphOutlineW,dc,ids[0],128|6,BASE,gray,BASE+512,BASE+96)==gray);
    u8 mask[512];
    CHECK(kwin_vm_read(vm,mask,BASE+512,gray));
    int drawn=0;
    for (u32 i=0;i<gray;i++) { CHECK(mask[i]<=64); if (mask[i]) drawn++; }
    CHECK(drawn>10);
    CHECK(G(GetGlyphOutlineW,dc,'w',1,BASE,512,BASE+512,BASE+96)==4*metrics[1]);
    CHECK(G(GetGlyphOutlineW,dc,'w',6,BASE,gray-1,BASE+512,BASE+96)==UINT32_MAX);
    CHECK(G(GetGlyphOutlineW,dc,'w',2,BASE,512,BASE+512,BASE+96)==UINT32_MAX);
    CHECK(G(GetGlyphOutlineW,dc,'w',6,BASE,gray,RO-2,BASE+96)==UINT32_MAX);
    CHECK(G(GetGlyphOutlineW,dc,'w',6,BASE,gray,BASE+10,BASE+96)==UINT32_MAX);
    CHECK(G(GetGlyphOutlineW,dc,0xffff,128,BASE,0,0,BASE+96)==UINT32_MAX);
    CHECK(G(SetTextAlign,dc,4)==UINT32_MAX && G(SetTextAlign,dc,16)==UINT32_MAX);
    CHECK(G(SetTextAlign,dc,0x19)==0 && G(MoveToEx,dc,60,30,0));
    i32 dx[8]={12,1,13,2,14,-1,15,4};
    CHECK(kwin_vm_write(vm,BASE+320,dx,sizeof dx));
    CHECK(G(SetBkColor,dc,0x110077)==0xffffff);
    rect(50,5,90,35);
    CHECK(G(ExtTextOutW,dc,-123,-123,0x2016,BASE,BASE+272,4,BASE+320));
    CHECK(G(GetCurrentPositionEx,dc,BASE+512) && kwin_vm_read(vm,size,BASE+512,8));
    CHECK(size[0]==114 && size[1]==36);
    CHECK(G(GetPixel,dc,50,5)==0x110077 && G(GetPixel,dc,90,5)!=0x110077);
    CHECK(G(SetTextAlign,dc,6)==0x19);
    CHECK(G(ExtTextOutW,dc,70,10,6,BASE,0,0,0));
    CHECK(G(SetBkColor,dc,0x224466)==0x110077);
    CHECK(!G(ExtTextOutW,dc,70,10,2,BASE,BASE+256,4,RO+PG-2));
    CHECK(!G(ExtTextOutW,dc,70,10,0x12,BASE,BASE+256+8,1,0));
    CHECK(G(GetPixel,dc,50,5)==0x110077); /* no partial opaque erase */
    CHECK(!G(ExtTextOutW,dc,70,10,0x2000,BASE,BASE+256,4,0));
    CHECK(G(ExtTextOutW,dc,70,10,4,BASE,BASE+256,4,0));
    CHECK(G(SetTextAlign,dc,0)==6);
    CHECK(kwg_end(123,dc));
}

static void lifetime_tests(void) {
    u64 dc=kwg_begin(123);
    CHECK(G(SetPixelV,dc,12,13,0x123455));
    CHECK(kwg_move(123,INT32_MAX,INT32_MIN,160,90));
    kwg_poll();
    CHECK(G(GetPixel,dc,12,13)==0x123455);
    int w,h;
    kwg_client(123,&w,&h); CHECK(w==160 && h==90);
    fail_next=true;
    CHECK(!kwg_move(123,0,0,200,140));
    kwg_client(123,&w,&h); CHECK(w==160 && h==90);
    CHECK(kwg_show(123,false) && kwg_show(123,true));
    kwg_poll();
    CHECK(wm_count()==1 && G(GetPixel,dc,12,13)==0x123455);
    CHECK(kwg_create(124,NULL,0,0,88,60));
    CHECK(kwg_show(124,true));
    CHECK(saw(8,123) && saw(7,124));
    CHECK(!kwg_end(124,dc));
    CHECK(kwg_move(124,500,500,INT32_MAX,INT32_MAX));
    kwg_client(124,&w,&h); CHECK(w<=640 && h<=480);
    count=0; key=(kev_t){'k',0,1}; kwg_poll();
    CHECK(saw(0x100,124) && !saw(0x100,123));
    kwg_destroy(124); kwg_poll();
    CHECK(wm_count()==1 && saw(7,123));
    kwg_destroy(123);
    CHECK(!G(SetPixelV,dc,12,13,123));
    CHECK(kwg_create(123,NULL,0,0,120,60));
    CHECK(kwg_show(123,true));
    kwg_poll();
    CHECK(wm_count()==1 && !kwg_end(123,dc));
    u64 fresh=kwg_begin(123);
    CHECK(fresh!=dc && G(GetPixel,fresh,12,13)==0xffffff);
    CHECK(kwg_end(123,fresh));
    kwg_destroy(123); kwg_poll();
    CHECK(!wm_count());
}
static void quotas(void) {
    unsigned baseline=allocs;
    for (int i=1;i<=KWG_WINDOWS;++i) CHECK(kwg_create(i,NULL,0,0,100,80));
    CHECK(!kwg_create(50,NULL,0,0,100,80));
    u64 dcs[KWG_DCS];
    for (int i=0;i<KWG_DCS;++i) { dcs[i]=kwg_begin(1); CHECK(dcs[i]!=0); }
    CHECK(!kwg_begin(2));
    for (int i=0;i<KWG_DCS;++i) CHECK(kwg_end(1,dcs[i]));
    u64 list[KWG_OBJECTS];
    for (int i=0;i<KWG_OBJECTS;++i) { list[i]=G(CreateSolidBrush,10+i); CHECK(list[i]); }
    CHECK(!G(CreateSolidBrush,3));
    CHECK(G(DeleteObject,list[4]));
    u64 brand=G(CreateSolidBrush,123);
    CHECK(brand && brand!=list[4] && !G(DeleteObject,list[4]));
    kwu_result r;
    CHECK(!kwg_call(vm,0x1af,(u64[13]){0},&r));
    CHECK(!kwg_call(NULL,KWG_GetStockObject,(u64[13]){0},&r));
    kwin_vm *other=kwin_vm_create(); CHECK(other);
    CHECK(!kwg_call(other,KWG_GetStockObject,(u64[13]){0},&r));
    kwin_vm_destroy(other);
    kwg_bind(NULL); wm_tick();
    CHECK(!wm_count() && baseline==allocs);
    CHECK(!kwg_call(vm,KWG_GetStockObject,(u64[13]){0},&r));
    kwg_bind(post); kwg_bind_vm(vm);
    CHECK(!G(DeleteObject,brand) && !kwg_begin(1));
    fail_next=true; CHECK(!kwg_create(1,NULL,0,0,160,80));
    CHECK(kwg_create(1,NULL,0,0,160,80));
    fail_next=true; CHECK(!kwg_show(1,true));
    CHECK(kwg_show(1,true)); kwg_poll();
    kwg_bind(NULL); wm_tick();
    CHECK(!wm_count() && baseline==allocs);
}
int main(void) {
    initialize(); input_tests(); draw_tests(); text_tests(); state_tests(); bitmap_tests(); raster_tests(); lifetime_tests(); quotas();
    kwin_vm_destroy(vm);
    printf("KamenOS GDI: %u checks, real WM/input/composition, font raster, DC isolation, cleanup: PASS\n",checks);
    return 0;
}
