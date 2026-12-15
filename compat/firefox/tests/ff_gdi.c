/* Host ABI/regression test with the real process/VM, WM, fonts, software
 * surfaces, guest thunks and GDI. No PE instruction or browser is run. */
#define main run_standalone_gdi
#include "../../gdi/test.c"
#undef main
#include "../kwin_ff_gdi.h"

static struct kwin_process process;
#define IMAGE 0x400000ull
#define TOP 0x70000000ull
#define SP (TOP-120)
#define RETURN (IMAGE+0x100)
static struct regs frame(u32 op,const u64 a[13]) {
    const u64 ret=RETURN;
    CHECK(kwin_vm_write(vm,SP,&ret,8) && kwin_vm_write(vm,SP+40,a+4,9*8));
    return (struct regs){.rax=op,.rcx=a[0],.rdx=a[1],.r8=a[2],.r9=a[3],
                        .rip=kwin_invoke_address(op)+7,.cs=0x23,.ss=0x1b,.vec=0x80,.rsp=SP};
}
static u64 submit(u32 op,const u64 a[13]) {
    struct regs r=frame(op,a),before=r;
    CHECK(kwin_ff_gdi_call(vm,&process,&r));
    before.rax=r.rax;
    CHECK(!memcmp(&r,&before,sizeof r));
    return r.rax;
}
#define FG(name,...) submit(KWG_##name,(u64[13]){__VA_ARGS__})
static void selectors(void) {
    u32 count=0;
#define E(dll,other,n,id,argc) do { \
    CHECK(kwin_ff_gdi_op(id) && kwin_ff_gdi_import(vm,dll,#n,0)==kwin_invoke_address(id)); \
    CHECK(!kwin_ff_gdi_import(vm,dll,#n,1) && !kwin_ff_gdi_import(vm,other,#n,0)); \
    CHECK(!kwin_ff_gdi_op(0x100000000ull+id)); ++count; \
} while(0);
#define R(n,id,argc) E("gdi32.dll","user32.dll",n,id,argc)
#define U(n,id,argc) E("user32.dll","gdi32.dll",n,id,argc)
    KWIN_GDI_APIS(R)
    KWIN_GDI_USER_APIS(U)
#undef R
#undef U
#undef E
    CHECK(count==68);
    CHECK(!kwin_ff_gdi_op(0x17f) && !kwin_ff_gdi_op(0x1af) && !kwin_ff_gdi_op(0x1d2));
    CHECK(!kwin_ff_gdi_import(NULL,"gdi32.dll","BitBlt",0) &&
          !kwin_ff_gdi_import(vm,NULL,"BitBlt",0) && !kwin_ff_gdi_import(vm,"gdi32.dll",NULL,0));
    CHECK(!kwin_ff_gdi_import(vm,"gdi32.dll","bitblt",0) &&
          !kwin_ff_gdi_import(vm,"kernel32.dll","GetPixel",0));
}
static void bad_calls(void) {
    struct regs good=frame(KWG_GdiFlush,(u64[13]){0});
    struct regs r=good;
    CHECK(!kwin_ff_gdi_call(vm,&process,NULL) && !kwin_ff_gdi_call(NULL,&process,&r) &&
          !kwin_ff_gdi_call(vm,NULL,&r));
    r.cs=8; CHECK(!kwin_ff_gdi_call(vm,&process,&r));
    r=good; r.ss=0x10; CHECK(!kwin_ff_gdi_call(vm,&process,&r));
    r=good; r.vec=0; CHECK(!kwin_ff_gdi_call(vm,&process,&r));
    r=good; r.err=1; CHECK(!kwin_ff_gdi_call(vm,&process,&r));
    r=good; r.rip++; CHECK(!kwin_ff_gdi_call(vm,&process,&r));
    r=good; r.rax|=0x100000000ull; CHECK(!kwin_ff_gdi_call(vm,&process,&r));
    r=good; r.rsp++; CHECK(!kwin_ff_gdi_call(vm,&process,&r));
    r=good; r.rsp=BASE+8; CHECK(!kwin_ff_gdi_call(vm,&process,&r));
    r=good; r.rsp=TOP-8; CHECK(!kwin_ff_gdi_call(vm,&process,&r));
    r=good;
    u64 address=BASE;
    CHECK(kwin_vm_write(vm,SP,&address,8) && !kwin_ff_gdi_call(vm,&process,&r));
    r=frame(KWG_StretchDIBits,(u64[13]){0});
    r.rsp=TOP-104;
    address=RETURN;
    CHECK(kwin_vm_write(vm,r.rsp,&address,8) && !kwin_ff_gdi_call(vm,&process,&r));
    r=frame(KWG_GdiFlush,(u64[13]){0});
    struct kwin_thread_view active={.teb=process.layout.teb,.tid=process.tid,
        .stack_limit=process.stack_limit,.stack_top=process.stack_top};
    process.active=&active;
    active.tid++; CHECK(!kwin_ff_gdi_call(vm,&process,&r)); active.tid--;
    active.teb+=PG; CHECK(!kwin_ff_gdi_call(vm,&process,&r)); active.teb-=PG;
    active.stack_top-=PG; CHECK(!kwin_ff_gdi_call(vm,&process,&r)); active.stack_top+=PG;
    active.stack_limit-=PG; CHECK(!kwin_ff_gdi_call(vm,&process,&r)); active.stack_limit+=PG;
    CHECK(kwin_ff_gdi_call(vm,&process,&r) && r.rax==1);
    process.active=NULL;
    kwin_vm *other=kwin_vm_create();
    CHECK(other && !kwin_ff_gdi_import(other,"gdi32.dll","GetPixel",0));
    CHECK(kwin_invoke_map(other) && kwin_vm_seal(other));
    CHECK(!kwin_ff_gdi_import(other,"gdi32.dll","CreateDIBSection",0));
    CHECK(!kwin_ff_gdi_call(other,&process,&good));
    kwin_vm_destroy(other);
    other=kwin_vm_create();
    CHECK(other && kwin_vm_map(other,KWIN_THUNK_VA,KWIN_THUNK_BYTES,
                              KWIN_VM_R|KWIN_VM_X,NULL,0));
    CHECK(!kwin_ff_gdi_import(other,"gdi32.dll","GdiFlush",0));
    kwin_vm_destroy(other);
}
static void surface(void) {
    CHECK(kwg_create(123,(u16[]){'A',0},4,4,270,120) && kwg_show(123,true));
    kwg_poll();
    u64 dc=kwg_begin(123);
    CHECK(dc);
    u32 e=0;
    CHECK(kwin_process_write_error(&process,711));
    rect(0,0,180,80);
    u64 brush=FG(CreateSolidBrush,0x33a0cf);
    CHECK(brush && FG(FillRect,dc,BASE,brush) && FG(GetPixel,dc,4,5)==0x33a0cf);
    CHECK(kwin_process_read_error(&process,&e) && e==711);
    CHECK(FG(DeleteObject,brush));
    CHECK(!FG(DeleteObject,brush) && kwin_process_read_error(&process,&e) && e && e!=711);
    const u32 hdr[10]={40,3,(u32)-2,(32u<<16)|1};
    const u32 px[6]={0xff123456,0xffedcba9,0xff010203,0xffaa9900,0xffbadbee,0xff004488};
    CHECK(kwin_vm_write(vm,BASE,hdr,40) && kwin_vm_write(vm,BASE+64,px,sizeof px));
    CHECK(FG(StretchDIBits,dc,4,5,3,2,0,0,3,2,BASE+64,BASE,0,0xcc0020)==2);
    CHECK(FG(GetPixel,dc,4,5)==0x563412 && FG(GetPixel,dc,6,6)==0x884400);
    u64 mem=FG(CreateCompatibleDC,dc);
    u64 dib=FG(CreateDIBSection,mem,BASE,0,BASE+56,0,0);
    u64 bits=0;
    CHECK(mem && dib && kwin_vm_read(vm,&bits,BASE+56,8) && bits==KWG_DIB_BASE);
    CHECK(kwin_vm_write(vm,bits,px,sizeof px));
    u64 old=FG(SelectObject,mem,dib);
    CHECK(old && FG(BitBlt,dc,10,10,3,2,mem,0,0,0xcc0020));
    CHECK(FG(GetPixel,dc,10,10)==0x563412 && FG(GetPixel,dc,12,11)==0x884400);
    CHECK(FG(SelectObject,mem,old)==dib && FG(DeleteObject,dib) && FG(DeleteDC,mem));
    const u16 word[]={'K','a','m','e','n',0};
    CHECK(kwin_vm_write(vm,BASE,word,sizeof word));
    CHECK(FG(GetTextExtentPoint32W,dc,BASE,5,BASE+20));
    u32 wh[2];
    CHECK(kwin_vm_read(vm,wh,BASE+20,sizeof wh) && wh[0] && wh[1]);
    CHECK(FG(ExtTextOutW,dc,55,18,0,0,BASE,5,0));
    CHECK(kwg_end(123,dc));
    kwg_destroy(123);
    kwg_poll();
    CHECK(!wm_count());
}
int main(void) {
    static u32 screen_pixels[640*480];
    screen=(surf_t){screen_pixels,640,480,{0,0,640,480}};
    wm_init();
    kwin_vm_test_cr3=virt_to_phys(kernel_root);
    kwin_vm_test_efer=0x501;
    /* The desktop retains a shared, immutable icon cache across processes;
     * warm the only title-bar icon before accounting for guest allocations. */
    gfx_icon(&screen,0,0,16,IC_WINDOW);
    const unsigned baseline=allocs;
    vm=kwin_vm_create();
    CHECK(vm && kwin_invoke_map(vm));
    CHECK(kwin_vm_map(vm,IMAGE,2*PG,KWIN_VM_R|KWIN_VM_X,NULL,0));
    CHECK(kwin_vm_map(vm,BASE,2*PG,KWIN_VM_R|KWIN_VM_W,NULL,0));
    CHECK(kwin_vm_map(vm,TOP-4*PG,4*PG,KWIN_VM_R|KWIN_VM_W,NULL,0));
    CHECK(kwin_process_fixture(&process,vm,"C:\\KamenOS\\Test.exe",IMAGE,2*PG,0x100,TOP-4*PG,TOP));
    CHECK(!kwin_ff_gdi_import(vm,"gdi32.dll","CreateDIBSection",0));
    CHECK(kwg_map_bitmap_pool(vm));
    selectors();
    CHECK(kwin_vm_seal(vm) && kwin_process_ready(&process));
    selectors();
    struct regs r=frame(KWG_GdiFlush,(u64[13]){0});
    CHECK(!kwin_ff_gdi_call(vm,&process,&r));
    kwg_bind(post); kwg_bind_vm(vm);
    bad_calls();
    surface();
    kwg_bind(NULL); wm_tick();
    r=frame(KWG_GdiFlush,(u64[13]){0});
    CHECK(!kwin_ff_gdi_call(vm,&process,&r));
    kwin_process_release(&process); kwin_vm_destroy(vm);
    CHECK(allocs==baseline);
    printf("KamenOS optional Win32 GDI bridge: %u checks, 68 names, sealed owner, 13-arg transfer, DIB, font raster: PASS\n",checks);
    return 0;
}
