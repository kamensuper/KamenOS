/* GDI software bitmap storage and copy-only transfers. All address, size
 * and row checks precede any drawing. Untrusted pointers are always guest
 * VAs; the kernel staging surface never aliases guest or desktop memory. */
#include "win_bitmap.h"

enum {
    MAX_IMAGES=32, MAX_EDGE=4096, MAX_PIXELS=8*1024*1024,
    DIB_PAGES=KWG_DIB_BYTES/KWIN_VM_PAGE_SIZE,
    SRCCOPY=0x00cc0020, MAX_EXTENT=32767
};
struct kwb_image {
    surf_t *canvas;
    int first,pages;
    bool bottom_up;
};
typedef struct {
    u32 size; i32 width,height; u16 planes,bits;
    u32 compression,bytes; i32 xppm,yppm; u32 used,important;
} dib_header;
_Static_assert(sizeof(dib_header)==40,"BITMAPINFOHEADER layout");
static kwb_image images[MAX_IMAGES];
static u8 occupied[DIB_PAGES];
static int total_pixels;
static u64 address(const kwb_image *im) { return KWG_DIB_BASE+(u64)im->first*KWIN_VM_PAGE_SIZE; }
bool kwg_map_bitmap_pool(kwin_vm *vm) {
    return kwin_vm_map(vm,KWG_DIB_BASE,KWG_DIB_BYTES,KWIN_VM_R|KWIN_VM_W,NULL,0);
}
static bool header(kwin_vm *vm,u64 ptr,dib_header *b,bool section) {
    if (!kwin_vm_read(vm,b,ptr,sizeof *b) || b->size!=sizeof *b ||
        b->width<=0 || b->width>MAX_EDGE || !b->height || b->height>MAX_EDGE ||
        b->height< -MAX_EDGE || b->planes!=1 || b->compression ||
        (b->bits!=32 && (section || b->bits!=24))) return false;
    return true;
}
static int allocate_pages(int pages) {
    int consecutive=0;
    for (int i=0;i<DIB_PAGES;++i) {
        consecutive=occupied[i]?0:consecutive+1;
        if (consecutive==pages) return i+1-pages;
    }
    return -1;
}
kwb_image *kwb_new(kwin_vm *vm,int w,int h,u64 bmi_addr,u64 out_bits) {
    int first=0,pages=0;
    bool bottom=false;
    if (bmi_addr || out_bits) {
        dib_header b;
        if (!header(vm,bmi_addr,&b,true) || !kwin_vm_check(vm,out_bits,8,KWIN_VM_W) ||
            (out_bits<KWG_DIB_BASE+KWG_DIB_BYTES && out_bits+8>KWG_DIB_BASE)) return NULL;
        w=b.width; h=b.height<0 ? -b.height : b.height; bottom=b.height>0;
        pages=(int)(((u64)w*h*4+KWIN_VM_PAGE_SIZE-1)/KWIN_VM_PAGE_SIZE);
        first=allocate_pages(pages);
        if (first<0 || !kwin_vm_cr3(vm) ||
            !kwin_vm_check(vm,KWG_DIB_BASE+(u64)first*KWIN_VM_PAGE_SIZE,
                           (u64)pages*KWIN_VM_PAGE_SIZE,KWIN_VM_R|KWIN_VM_W)) return NULL;
    }
    if (w<=0 || h<=0 || w>MAX_EDGE || h>MAX_EDGE || w*h>MAX_PIXELS-total_pixels) return NULL;
    int index=0;
    while (index<MAX_IMAGES && images[index].canvas) ++index;
    if (index==MAX_IMAGES) return NULL;
    surf_t *s=surf_new(w,h);
    if (!s) return NULL;
    memset(s->px,0,(size_t)w*h*4);
    kwb_image *im=&images[index];
    *im=(kwb_image){s,first,pages,bottom};
    if (pages) {
        u64 va=address(im);
        if (!kwin_vm_write(vm,va,s->px,(u64)w*h*4) || !kwin_vm_write(vm,out_bits,&va,8)) {
            surf_free(s); *im=(kwb_image){0}; return NULL;
        }
        memset(occupied+first,1,(size_t)pages);
    }
    total_pixels+=w*h;
    return im;
}
void kwb_delete(kwb_image *im) {
    if (!im || !im->canvas) return;
    if (im->pages) memset(occupied+im->first,0,(size_t)im->pages);
    total_pixels-=im->canvas->w*im->canvas->h;
    surf_free(im->canvas);
    *im=(kwb_image){0};
}
surf_t *kwb_surface(kwb_image *im) { return im ? im->canvas : NULL; }
bool kwb_sync(kwin_vm *vm,kwb_image *im,bool to_guest) {
    if (!im || !im->pages) return true;
    surf_t *s=im->canvas;
    if (!s) return false;
    u64 va=address(im),size=(u64)s->w*s->h*4;
    if (!im->bottom_up)
        return to_guest ? kwin_vm_write(vm,va,s->px,size) : kwin_vm_read(vm,s->px,va,size);
    /* Rows in a bottom-up DIB are reversed. The guest VM cannot change
     * mappings once sealed; still preflight the whole span for atomicity. */
    if (!kwin_vm_check(vm,va,size,to_guest?KWIN_VM_W:KWIN_VM_R)) return false;
    u64 stride=(u64)s->w*4;
    for (int y=0;y<s->h;++y) {
        u32 *row=s->px+(size_t)(s->h-1-y)*s->w;
        bool ok=to_guest?kwin_vm_write(vm,va,row,stride):kwin_vm_read(vm,row,va,stride);
        if (!ok) return false;
        va+=stride;
    }
    return true;
}

/* Source/destination edges are half-open. Reflect a negative extent about
 * its origin instead of taking abs(INT_MIN), then clip only the destination.
 * Sampling uses the original (unclipped) rectangles, preserving scale phase. */
typedef struct { int lo,n; bool reverse; } axis;
static bool normal(axis *a,i32 origin,i32 length) {
    if (!length || length< -MAX_EXTENT || length>MAX_EXTENT ||
        origin< -MAX_EXTENT || origin>MAX_EXTENT) return false;
    a->reverse=length<0;
    a->lo=length<0 ? origin+length : origin;
    a->n=length<0 ? -length : length;
    return true;
}
static int sample(axis d,axis s,int p) {
    int step=(p-d.lo)*s.n/d.n;
    return s.lo+((d.reverse!=s.reverse)?s.n-1-step:step);
}
typedef struct { const u8 *data; int w,h,pitch,bpp; bool bottom; } source;
static int copy(surf_t *dst,source src,rect_t to,rect_t from,bool *ok) {
    axis dx,dy,sx,sy;
    *ok=false;
    if (!normal(&dx,to.x,to.w) || !normal(&dy,to.y,to.h) ||
        !normal(&sx,from.x,from.w) || !normal(&sy,from.y,from.h) ||
        sx.lo<0 || sy.lo<0 || sx.lo+sx.n>src.w || sy.lo+sy.n>src.h) return 0;
    if (src.bottom) sy.lo=src.h-sy.lo-sy.n;
    rect_t dst_region=rect_isect(dst->clip,R(dx.lo,dy.lo,dx.n,dy.n));
    *ok=true;
    if (rect_empty(dst_region)) return 0;
    for (int y=dst_region.y;y<dst_region.y+dst_region.h;++y) {
        int row=sample(dy,sy,y);
        if (src.bottom) row=src.h-1-row;
        const u8 *line=src.data+(size_t)row*src.pitch;
        u32 *out=dst->px+(size_t)y*dst->w;
        for (int x=dst_region.x;x<dst_region.x+dst_region.w;++x) {
            const u8 *p=line+(size_t)sample(dx,sx,x)*src.bpp;
            out[x]=0xff000000u|((u32)p[2]<<16)|((u32)p[1]<<8)|p[0];
        }
    }
    return (dy.reverse!=sy.reverse || dx.reverse!=sx.reverse) ? -sy.n : sy.n;
}
bool kwb_blit(surf_t *dst,surf_t *src,bool stretch,const u64 a[13]) {
    if (!dst || !src || (u32)a[stretch?10:8]!=SRCCOPY) return false;
    rect_t to=R((i32)a[1],(i32)a[2],(i32)a[3],(i32)a[4]);
    rect_t from=R((i32)a[6],(i32)a[7],stretch?(i32)a[8]:to.w,stretch?(i32)a[9]:to.h);
    if (!stretch && (to.w<=0 || to.h<=0)) return false;
    /* A self-overlap must not smear: source samples all belong to the
     * pre-copy image, even for mirrored stretches and partial clipping. */
    void *tmp=NULL;
    if (dst==src) {
        size_t bytes=(size_t)src->w*src->h*4;
        tmp=kmalloc_try(bytes);
        if (!tmp) return false;
        memcpy(tmp,src->px,bytes);
    }
    source view={tmp?(const u8 *)tmp:(const u8 *)src->px,src->w,src->h,src->w*4,4,false};
    bool ok;
    (void)copy(dst,view,to,from,&ok);
    if (tmp) kfree(tmp);
    return ok;
}
int kwb_dib(kwin_vm *vm,surf_t *dst,const u64 a[13]) {
    dib_header b;
    if (!dst || (u32)a[11] || (u32)a[12]!=SRCCOPY || !header(vm,a[10],&b,false)) return 0;
    int w=b.width,h=b.height<0?-b.height:b.height,bpp=b.bits/8;
    int pitch=(w*bpp+3)&~3;
    u64 bytes=(u64)pitch*h;
    if (bytes>KWG_DIB_BYTES || !kwin_vm_check(vm,a[9],bytes,KWIN_VM_R)) return 0;
    u8 *raw=kmalloc_try((size_t)bytes);
    if (!raw) return 0;
    int result=0;
    if (kwin_vm_read(vm,raw,a[9],bytes)) {
        source src={raw,w,h,pitch,bpp,b.height>0};
        rect_t to=R((i32)a[1],(i32)a[2],(i32)a[3],(i32)a[4]);
        rect_t from=R((i32)a[5],(i32)a[6],(i32)a[7],(i32)a[8]);
        bool ok;
        result=copy(dst,src,to,from,&ok);
    }
    kfree(raw);
    return result;
}

/* Win64 BITMAP and DIBSECTION include pointer-size padding. Use explicit
 * zero members so a bytewise write cannot leak kernel stack padding. */
typedef struct {
    i32 type,width,height,pitch;
    u16 planes,bits;
    u32 reserved;
    u64 address;
} win_bitmap;
typedef struct {
    win_bitmap bm;
    dib_header header;
    u32 masks[3],reserved;
    u64 handle;
    u32 offset,tail;
} win_dib_section;
_Static_assert(sizeof(win_bitmap)==32 && sizeof(win_dib_section)==104 &&
               __builtin_offsetof(win_dib_section,handle)==88,
               "Win64 bitmap structure layout");

int kwb_describe(kwin_vm *vm,kwb_image *im,i32 capacity,u64 dest) {
    surf_t *s=kwb_surface(im);
    if (im && !s) return 0;
    int w=s?s->w:1,h=s?s->h:1;
    bool dib=im && im->pages;
    win_dib_section result={
        .bm={0,w,h,w*4,1,32,0,dib?address(im):0},
        .header={sizeof(dib_header),w,dib && !im->bottom_up ? -h : h,1,32,0,(u32)w*h*4}
    };
    int size=(int)sizeof(result.bm);
    if (dib && capacity>=(int)sizeof(result)) size=(int)sizeof(result);
    if (!dest) return size;
    return capacity>=size && kwin_vm_write(vm,dest,&result,(u32)size) ? size : 0;
}

/* GetDIBits supports the two BI_RGB formats used by the software path.
 * First/length are scan numbers in the requested output orientation.
 * Converted RGB rows include 4-byte alignment, always zero-fill padding.
 * Query and both output buffers are preflighted before publishing data. */
int kwb_readback(kwin_vm *vm,kwb_image *im,const u64 a[13]) {
    surf_t *s=kwb_surface(im);
    dib_header b;
    if (!s || (u32)a[6]!=0 || !kwin_vm_read(vm,&b,a[5],sizeof b) ||
        !kwin_vm_check(vm,a[5],sizeof b,KWIN_VM_W) || b.size!=sizeof b) return 0;
    if (!a[4] && !b.bits) {
        b=(dib_header){sizeof b,s->w,s->h,1,32};
    } else if (b.width!=s->w || (b.height!=s->h && b.height!=-s->h) ||
               b.planes!=1 || b.compression || (b.bits!=24 && b.bits!=32)) {
        return 0;
    }
    const u32 pitch=((u32)s->w*(b.bits/8)+3)&~3u;
    b.bytes=pitch*(u32)s->h; b.used=b.important=0;
    if (!a[4]) return kwin_vm_write(vm,a[5],&b,sizeof b) ? s->h : 0;
    u32 start=(u32)a[2],lines=(u32)a[3];
    if (start>=(u32)s->h || !lines) return 0;
    lines=MIN(lines,(u32)s->h-start);
    u64 span=(u64)lines*pitch;
    if (!kwin_vm_check(vm,a[4],span,KWIN_VM_W) ||
        (a[4]<a[5]+sizeof b && a[5]<a[4]+span) || !kwb_sync(vm,im,false)) return 0;
    u8 *row=b.bits==24 ? kmalloc_try(pitch) : NULL;
    if (b.bits==24 && !row) return 0;
    if (row) memset(row,0,pitch);
    bool ok=true;
    for (u32 i=0;i<lines && ok;i++) {
        u32 y=b.height<0 ? start+i : (u32)s->h-1-(start+i);
        const u32 *pixels=s->px+(size_t)y*s->w;
        if (row) for (int x=0;x<s->w;x++) {
            u32 rgb=pixels[x];
            row[3*x]=(u8)rgb; row[3*x+1]=(u8)(rgb>>8); row[3*x+2]=(u8)(rgb>>16);
        }
        ok=kwin_vm_write(vm,a[4]+(u64)i*pitch,row?row:(const u8*)pixels,pitch);
    }
    if (row) kfree(row);
    return ok && kwin_vm_write(vm,a[5],&b,sizeof b) ? (int)lines : 0;
}

/* CreateBitmap is restricted to the native, top-down 32bpp device format.
 * CreateDIBitmap accepts BI_RGB 24 / 32bpp with optional CBM_INIT (4).
 * A failed conversion destroys the unregistered object, never returning
 * a handle for an incomplete bitmap. */
kwb_image *kwb_from_raw(kwin_vm *vm,const u64 a[13],bool dib) {
    if (!dib) {
        if ((u32)a[2]!=1 || (u32)a[3]!=32) return NULL;
        kwb_image *im=kwb_new(vm,(i32)a[0],(i32)a[1],0,0);
        if (!im || !a[4]) return im;
        surf_t *s=im->canvas;
        if (kwin_vm_read(vm,s->px,a[4],(u64)s->w*s->h*4)) return im;
        kwb_delete(im);
        return NULL;
    }
    dib_header b;
    if (!header(vm,a[1],&b,false) || ((u32)a[2]!=4 && (u32)a[2]!=0) ||
        (u32)a[5]!=0) return NULL;
    int h=b.height<0?-b.height:b.height;
    kwb_image *im=kwb_new(vm,b.width,h,0,0);
    if (!im || !(u32)a[2]) return im;
    dib_header bits;
    if (header(vm,a[4],&bits,false) && bits.width==b.width &&
        (bits.height==h || bits.height==-h)) {
        const u64 copy_args[13]={0,0,0,(u32)b.width,(u32)h,0,0,(u32)b.width,
                                 (u32)h,a[3],a[4],0,SRCCOPY};
        if (kwb_dib(vm,im->canvas,copy_args)==h) return im;
    }
    kwb_delete(im);
    return NULL;
}
