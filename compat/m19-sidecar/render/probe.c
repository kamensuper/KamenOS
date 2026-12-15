/* One contract, two transports: the production kwg_call host harness or an
 * ordinary Win64 fixture. No Firefox code, synthetic browser or screen capture. */
#ifdef _WIN32
# define WIN32_LEAN_AND_MEAN
# include <windows.h>
# define G(api, ...) api(__VA_ARGS__)
# define CHECK(expr) do { if (!(expr)) { emit("M19-RASTER: failed " STR(__LINE__) "\n"); ExitProcess(1); } } while (0)
# define STR(n) STR2(n)
# define STR2(n) #n
static void emit(const char *s) {
    DWORD n=0, written=0;
    while (s[n]) ++n;
    if (!WriteFile(GetStdHandle(STD_OUTPUT_HANDLE),s,n,&written,NULL) || written!=n) ExitProcess(2);
}
typedef void *bits_t;
typedef BITMAPINFO header_t;
static header_t header(int w,int h) {
    return (header_t){.bmiHeader={.biSize=sizeof(BITMAPINFOHEADER),.biWidth=w,.biHeight=-h,
        .biPlanes=1,.biBitCount=32,.biCompression=BI_RGB}};
}
static HBITMAP dib(HDC dc,int w,int h,bits_t *pixels) {
    header_t info=header(w,h);
    return CreateDIBSection(dc,&info,DIB_RGB_COLORS,pixels,NULL,0);
}
static void put(bits_t data,unsigned index,unsigned value) { ((DWORD *)data)[index]=value; }
static int direct(HDC dst) {
    header_t info=header(2,1);
    DWORD rgb[2]={0xff338855,0xffdd44aa};
    return StretchDIBits(dst,8,2,4,2,0,0,2,1,rgb,&info,DIB_RGB_COLORS,SRCCOPY);
}
#else
# define main gdi_regression_main
# include "../../gdi/test.c"
# undef main
# define emit(s) fputs(s,stdout)
typedef u64 HDC,HGDIOBJ,HBITMAP,bits_t;
enum { RASTERCAPS=38, RC_BITBLT=1, RC_BITMAP64=8, RC_STRETCHBLT=0x800, RC_STRETCHDIB=0x2000,
       BITSPIXEL=12, LOGPIXELSX=88, SRCCOPY=0xcc0020, SRCPAINT=0xee0086, HALFTONE=4 };
static void header(int w,int h) {
    const u32 info[10]={40,(u32)w,(u32)-h,1|(32u<<16)};
    CHECK(kwin_vm_write(vm,BASE,info,sizeof info));
}
static HBITMAP dib(HDC dc,int w,int h,bits_t *pixels) {
    header(w,h);
    const u64 hbm=G(CreateDIBSection,dc,BASE,0,BASE+48,0,0);
    if (hbm) CHECK(kwin_vm_read(vm,pixels,BASE+48,8));
    return hbm;
}
static void put(bits_t data,unsigned index,unsigned value) {
    CHECK(kwin_vm_write(vm,data+4ULL*index,&value,4));
}
static int direct(HDC dst) {
    const u32 rgb[2]={0xff338855,0xffdd44aa};
    header(2,1);
    CHECK(kwin_vm_write(vm,BASE+64,rgb,sizeof rgb));
    return (int)G(StretchDIBits,dst,8,2,4,2,0,0,2,1,BASE+64,BASE,0,SRCCOPY);
}
#endif

static int probe(void) {
    const unsigned want=RC_BITBLT|RC_BITMAP64|RC_STRETCHBLT|RC_STRETCHDIB;
    HDC src=G(CreateCompatibleDC,0), dst=G(CreateCompatibleDC,0);
    CHECK(src && dst && src!=dst);
    bits_t pixels=0,other=0;
    HBITMAP a=dib(src,800,600,&pixels), b=dib(dst,800,600,&other);
    CHECK(a && b && pixels && other && pixels!=other);
    HGDIOBJ old_a=G(SelectObject,src,a),old_b=G(SelectObject,dst,b);
    CHECK(old_a && old_b);
    CHECK(G(GetDeviceCaps,src,BITSPIXEL)==32 && G(GetDeviceCaps,dst,LOGPIXELSX)==96);
    CHECK(G(GdiFlush));
    /* Touch the last row, not just the first 64 KiB. DIB is BGRX; GetPixel
     * reports a COLORREF. The inverted channel order is deliberate. */
    put(pixels,800*600-2,0xff123456);
    put(pixels,800*600-1,0xff9a34bc);
    CHECK(G(BitBlt,dst,2,2,2,1,src,798,599,SRCCOPY));
    CHECK(G(GetPixel,dst,2,2)==0x563412 && G(GetPixel,dst,3,2)==0xbc349a);
    CHECK(G(StretchBlt,dst,2,4,4,2,src,798,599,2,1,SRCCOPY));
    CHECK(G(GetPixel,dst,3,5)==0x563412 && G(GetPixel,dst,4,5)==0xbc349a);
    CHECK(direct(dst)==1);
    CHECK(G(GetPixel,dst,9,3)==0x558833 && G(GetPixel,dst,10,3)==0xaa44dd);
    CHECK(!G(BitBlt,dst,2,2,1,1,src,799,599,SRCPAINT));
    CHECK(G(GetPixel,dst,2,2)==0x563412 && !G(SetStretchBltMode,dst,HALFTONE));
    const unsigned caps=G(GetDeviceCaps,src,RASTERCAPS);
    CHECK((unsigned)G(GetDeviceCaps,dst,RASTERCAPS)==caps);
    CHECK(G(SelectObject,src,old_a)==a && G(SelectObject,dst,old_b)==b);
    CHECK(G(DeleteObject,a) && G(DeleteObject,b));
    /* Full-size 1024x768 needs 3 MiB. A second 3 MiB buffer must fail,
     * not exceed the existing 4 MiB process DIB limit. */
    bits_t large=0,unused=0;
    HBITMAP c=dib(src,1024,768,&large);
    CHECK(c && large && !dib(dst,1024,768,&unused));
    CHECK(G(DeleteObject,c));
    CHECK(G(DeleteDC,src) && G(DeleteDC,dst));
    emit("M19-RASTER: copies and pool checks passed\n");
    if (caps==0) { emit("M19-RASTER: RASTERCAPS=0\n"); return 38; }
    CHECK(caps==want);
    emit("M19-RASTER: RASTERCAPS=0x2809\n");
    return 0;
}
#ifdef _WIN32
void WINAPI WinMainCRTStartup(void) { ExitProcess((UINT)probe()); }
#else
int main(void) {
    initialize();
    /* Warm the shared title icon once, before measuring live guest allocations. */
    gfx_icon(&screen,0,0,16,IC_WINDOW);
    const unsigned previous=allocs;
    int rc=probe();
    CHECK(kwg_create(123,NULL,4,4,240,100) && kwg_show(123,true));
    kwg_poll();
    u64 dc=kwg_begin(123);
    CHECK(dc && G(GetDeviceCaps,dc,RASTERCAPS)==(rc?0:0x2809));
    CHECK(!G(GetDeviceCaps,dc,0x7fff) && !last_error);
    CHECK(kwg_clip(123,dc,9,2,11,4));
    CHECK(direct(dc)==1);
    CHECK(kwg_end(123,dc));
    kwg_poll();
    win_t *w=wm_focus();
    CHECK(w && pixel(w->r.x+8,w->r.y+3)==0xffffffff);
    CHECK(pixel(w->r.x+9,w->r.y+3)==0xff338855);
    CHECK(pixel(w->r.x+10,w->r.y+3)==0xffdd44aa);
    CHECK(pixel(w->r.x+11,w->r.y+3)==0xffffffff);
    CHECK(!G(GetDeviceCaps,dc,RASTERCAPS) && last_error);
    kwg_destroy(123); kwg_bind(NULL); wm_tick();
    CHECK(!wm_count() && allocs==previous);
    kwin_vm_destroy(vm);
    printf("host: %u checks, clipped front buffer and cleanup passed\n",checks);
    return rc;
}
#endif
