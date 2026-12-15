/* KamenOS: a bounded, software GDI subset for the synchronous Win64 lab.
 * Every HDC names a client or process-local memory surface; no screen DC,
 * physical pointers or process-shared handles. All guest buffers copied
 * through the sealed VM. USER32/Win32 pointers are never C pointers here. */
#include "win_bitmap.h"
#define EMPTY_BMP 0x64000200ULL

enum {
    PEN=1, BRUSH=2, DC=3, FONT=6, BITMAP=7, REGION=8, MEMDC=10,
    STOCK_BASE=0x64000000, SYSTEM_BASE=0x64000100,
    MAX_TEXT=1024, MAX_COORD=32767,
    ERR_HANDLE=6, ERR_MEMORY=8, ERR_PARAMETER=87, ERR_ADDRESS=998
};
#define STOCK(n) ((u64)STOCK_BASE+(n))
#define BAD_COLOR 0xffffffffu
typedef struct { i32 l,t,r,b; } win_rect;
typedef struct { i32 x,y; } win_point;
typedef struct {
    i32 height,width,escapement,orientation,weight;
    u8 italic,underline,strikeout,charset,out,clip,quality,pitch;
    u16 face[32];
} win_font;
typedef struct {
    u64 id;
    u32 type, color; /* COLORREF: 0x00bbggrr */
    font_t *font;
    bool hollow;
    kwb_image *image;
    win_font logical;
    rect_t region;
    i32 pen_width;
} object;
typedef struct {
    u64 brush,pen,font,bitmap;
    u32 fg,bg,mode,brush_color,pen_color,align;
    i32 x,y;
    bool limited;
    rect_t clip;
} draw_state;
enum { SAVE_LIMIT=16 };
typedef struct {
    u64 id,hwnd;
    surf_t tiny;
    u32 tiny_pixel,depth;
    bool updating;
    rect_t update; /* BeginPaint limit is not part of the application clip. */
    draw_state state,saved[SAVE_LIMIT];
} context;
_Static_assert(sizeof(win_font)==92 && sizeof(win_rect)==16 && sizeof(win_point)==8,
               "Win64 ABI mismatch");

static kwin_vm *owner;
static object objects[KWG_OBJECTS];
static context contexts[KWG_DCS];
static u32 next_id=0x65000000;
static u64 token(void) {
    /* Never recycle an old token, including on process restart. */
    return next_id<0x70000000 ? next_id++ : 0;
}
static u32 swap_rb(u32 c) { return ((c&255)<<16) | (c&0xff00) | ((c>>16)&255); }
static context *get_dc(u64 h) {
    if (h) for (int i=0;i<KWG_DCS;++i) if (contexts[i].id==h) return &contexts[i];
    return NULL;
}
static object *get_object(u64 h) {
    if (h) for (int i=0;i<KWG_OBJECTS;++i) if (objects[i].id==h) return &objects[i];
    return NULL;
}
static u64 make_object(object o) {
    for (int i=0;i<KWG_OBJECTS;++i) if (!objects[i].id) {
        o.id=token();
        if (!o.id) return 0;
        objects[i]=o; return o.id;
    }
    return 0;
}

void kwg_bind_vm(kwin_vm *vm) { if (!owner) owner=vm; }
void kwg_release_objects(u64 hwnd) {
    for (int i=0;i<KWG_DCS;++i)
        if (!hwnd || contexts[i].hwnd==hwnd) contexts[i]=(context){0};
    if (!hwnd) {
        for (int i=0;i<KWG_OBJECTS;++i) kwb_delete(objects[i].image);
        memset(objects,0,sizeof objects);
        owner=NULL;
    }
}
static kwb_image *image(context *dc) {
    object *o=dc && !dc->hwnd ? get_object(dc->state.bitmap) : NULL;
    return o ? o->image : NULL;
}
static surf_t *target(context *dc) {
    if (!dc) return NULL;
    if (dc->hwnd) return kwg_backing(dc->hwnd);
    if (dc->state.bitmap==EMPTY_BMP) return &dc->tiny;
    return kwb_surface(image(dc));
}
static u64 open_dc(u64 hwnd) {
    for (int i=0;i<KWG_DCS;++i) if (!contexts[i].id) {
        u64 h=token();
        if (!h) return 0;
        contexts[i]=(context){.id=h,.hwnd=hwnd,.state={.brush=STOCK(0),.pen=STOCK(7),
            .font=STOCK(13),.mode=2,.bg=0xffffff,.brush_color=0xffffff}};
        if (!hwnd) {
            contexts[i].state.bitmap=EMPTY_BMP;
            contexts[i].tiny=(surf_t){&contexts[i].tiny_pixel,1,1,{0,0,1,1}};
        }
        return h;
    }
    return 0;
}
u64 kwg_begin(u64 hwnd) {
    return owner && hwnd && kwg_backing(hwnd) ? open_dc(hwnd) : 0;
}
bool kwg_end(u64 hwnd,u64 hdc) {
    context *dc=get_dc(hdc);
    if (!hwnd || !dc || dc->hwnd!=hwnd) return false;
    *dc=(context){0};
    kwg_dirty(hwnd);
    return true;
}

/* Return a Kamen theme colour in Win32 COLORREF channel order. */
static bool sys_color(u32 n,u32 *color) {
    u32 c;
    switch (n) {
    case 0: case 4: case 15: case 30: c=cfg.win_bg; break;
    case 1: case 12: c=cfg.desk1; break;
    case 2: c=cfg.title1; break;
    case 3: c=cfg.ititle1; break;
    case 5: c=cfg.base_bg; break;
    case 6: case 10: case 11: case 16: case 21: c=cfg.border; break;
    case 7: case 18: case 23: c=cfg.win_fg; break;
    case 8: c=cfg.base_fg; break;
    case 9: c=cfg.title_fg; break;
    case 13: case 26: case 29: c=cfg.accent; break;
    case 14: case 20: c=0xffffff; break;
    case 17: c=col_mix(cfg.win_bg,cfg.win_fg,128); break;
    case 19: c=cfg.ititle_fg; break;
    case 22: c=col_light(cfg.win_bg,40); break;
    case 24: c=0xffffe1; break;
    case 27: c=cfg.title2; break;
    case 28: c=cfg.ititle2; break;
    default: return false;
    }
    *color=swap_rb(c);
    return true;
}
/* Resolve prepared, stock and system brushes. Pseudo-handle COLOR_xxx+1
 * is accepted only for FillRect/FrameRect, never for SelectObject. */
static bool resolve(context *dc,u64 h,bool pseudo,object *out) {
    object *o=get_object(h);
    if (o) { *out=*o; return true; }
    *out=(object){.id=h};
    if (h==EMPTY_BMP) { out->type=BITMAP; return true; }
    if ((h>=SYSTEM_BASE && h<SYSTEM_BASE+31) || (pseudo && h>=1 && h<=31)) {
        out->type=BRUSH;
        return sys_color((u32)(h>=SYSTEM_BASE ? h-SYSTEM_BASE : h-1),&out->color);
    }
    if (h<STOCK_BASE || h>STOCK(19)) return false;
    u32 n=(u32)(h-STOCK_BASE);
    if (n<=5 || n==18) {
        static const u32 shades[]={0xffffff,0xc0c0c0,0x808080,0x404040,0,0};
        out->type=BRUSH;
        out->color=n==18 ? (dc?dc->state.brush_color:0xffffff) : shades[n];
        out->hollow=n==5;
    } else if (n<=8 || n==19) {
        out->type=PEN;
        out->color=(n==19 && dc) ? dc->state.pen_color : (n==6?0xffffff:0);
        out->hollow=n==8;
        out->pen_width=1;
    } else if ((n>=10 && n<=14) || n==16 || n==17) {
        out->type=FONT;
        bool mono=n==10 || n==11 || n==16;
        out->font=font_get(mono?FACE_MONO:FACE_SANS,false,14);
        out->logical=(win_font){.height=-14,.weight=400,.pitch=mono?0x31:0x22};
        const char *name=mono?"DejaVu Sans Mono":"DejaVu Sans";
        for (u32 j=0;name[j];++j) out->logical.face[j]=(u8)name[j];
    } else return false;
    return true;
}
static u64 *selected(context *dc,u32 type) {
    if (type==PEN) return &dc->state.pen;
    if (type==BRUSH) return &dc->state.brush;
    if (type==FONT) return &dc->state.font;
    if (type==BITMAP && !dc->hwnd) return &dc->state.bitmap;
    return NULL;
}
/* A saved DC holds references just like the current selection. Preserve the
 * one-DC-per-bitmap rule across SaveDC/RestoreDC as well. */
static bool state_references(const draw_state *s,u64 h) {
    return s->brush==h || s->pen==h || s->font==h || s->bitmap==h;
}
static bool in_use(u64 h,const context *except) {
    for (int i=0;i<KWG_DCS;i++) {
        const context *p=&contexts[i];
        if (!p->id || p==except) continue;
        if (state_references(&p->state,h)) return true;
        for (u32 j=0;j<p->depth;j++) if (state_references(&p->saved[j],h)) return true;
    }
    return false;
}
static bool remove_object(u64 h) {
    object *o=get_object(h);
    if (!o) { object stock; return resolve(NULL,h,false,&stock); }
    if (in_use(h,NULL)) return false;
    kwb_delete(o->image);
    *o=(object){0};
    return true;
}
static bool comparable(const u16 *face,const char *prefix) {
    while (*prefix) {
        u16 c=*face++;
        if (c>='A' && c<='Z') c+='a'-'A';
        if (c!=(u8)*prefix++) return false;
    }
    return true;
}
static u64 create_font(const win_font *lf) {
    /* KamenOS embeds a small raster set. Map face families + weight to
     * the nearest size. Unsupported rotation/styles must not report success. */
    if (lf->height<-512 || lf->height>512 || lf->width || lf->escapement ||
        lf->orientation || lf->italic || lf->underline || lf->strikeout) return 0;
    int face=FACE_SANS;
    if ((lf->pitch&3)==1 || (lf->pitch&0xf0)==0x30 || comparable(lf->face,"consolas") ||
        comparable(lf->face,"courier") || comparable(lf->face,"mono")) face=FACE_MONO;
    else if ((lf->pitch&0xf0)==0x10 || comparable(lf->face,"times") ||
             comparable(lf->face,"georgia") || comparable(lf->face,"serif")) face=FACE_SERIF;
    int size=lf->height<0 ? -lf->height : lf->height;
    return make_object((object){.type=FONT,.font=font_get(face,lf->weight>=600,size?size:14),.logical=*lf});
}

static bool in_bounds(surf_t *s,int x,int y) { return rect_has(s->clip,x,y); }
static bool coords(i32 x,i32 y) { return x>=-MAX_COORD && x<=MAX_COORD && y>=-MAX_COORD && y<=MAX_COORD; }
/* Clip before subtraction, preserving one pixel beyond each edge so a
 * clipped outline cannot turn an offscreen edge into a spurious border. */
static rect_t clipped(surf_t *s,win_rect v) {
    int l=CLAMP(v.l,-1,s->w+1),t=CLAMP(v.t,-1,s->h+1);
    int r=CLAMP(v.r,-1,s->w+1),b=CLAMP(v.b,-1,s->h+1);
    return R(l,t,MAX(0,r-l),MAX(0,b-t));
}
bool kwg_clip(u64 hwnd,u64 hdc,i32 left,i32 top,i32 right,i32 bottom) {
    context *dc=get_dc(hdc);
    surf_t *s=kwg_backing(hwnd);
    if (!dc || dc->hwnd!=hwnd || !s) return false;
    dc->updating=true;
    dc->update=rect_isect(clipped(s,(win_rect){left,top,right,bottom}),s->clip);
    return true;
}
static void outline(surf_t *s,rect_t r,u32 color) {
    if (r.w==1 || r.h==1) gfx_fill(s,r,color); else gfx_frame(s,r,color);
}
static void invert(surf_t *s,rect_t r) {
    r=rect_isect(r,s->clip);
    for (int y=r.y;y<r.y+r.h;++y)
        for (int x=r.x;x<r.x+r.w;++x) s->px[(size_t)y*s->w+x]^=0xffffff;
}
static void line(surf_t *s,int x,int y,int tx,int ty,u32 color) {
    /* LineTo does not draw the endpoint. All coordinates checked to ±32767. */
    int dx=tx>x ? tx-x : x-tx, dy=ty>y ? ty-y : y-ty;
    int sx=x<tx?1:-1, sy=y<ty?1:-1, err=dx-dy;
    while (x!=tx || y!=ty) {
        if (in_bounds(s,x,y)) s->px[(size_t)y*s->w+x]=0xff000000u|color;
        int e=err*2;
        if (e>-dy) { err-=dy; x+=sx; }
        if (e<dx) { err+=dx; y+=sy; }
    }
}

/* Bounded local scratch for one synchronous syscall. No guest storage
 * retained at a call boundary; the only outputs are lengths and pixels.
 * A counted string may end at the last two bytes of a readable page. */
static bool read_text(kwin_vm *vm,u64 ptr,i32 count,bool terminated,char *dst,int *bytes) {
    u16 src[MAX_TEXT+1];
    if (terminated && count==-1) {
        if (ptr>UINT64_MAX-2*MAX_TEXT) return false;
        for (count=0;count<=MAX_TEXT;++count) {
            if (!kwin_vm_read(vm,&src[count],ptr+(u64)count*2,2)) return false;
            if (!src[count]) break;
        }
    } else if (count<0 || count>MAX_TEXT ||
               (count && !kwin_vm_read(vm,src,ptr,(u64)count*2))) return false;
    if (count>MAX_TEXT) return false;
    int n=0;
    for (int i=0;i<count;++i) {
        u16 c=src[i];
        if (c>=0xd800 && c<0xdc00 && i+1<count && src[i+1]>=0xdc00 && src[i+1]<0xe000) ++i;
        if (c>=0xd800 && c<0xe000) c='?';
        if (!c) c=' ';
        n+=utf8_enc(dst+n,c);
    }
    dst[n]=0;
    *bytes=n;
    return true;
}
static void text_run(surf_t *s,context *dc,font_t *f,const char *str,int n,int w,int x,int y) {
    if (dc->state.mode==2) gfx_fill(s,R(x,y,w,font_h(f)),swap_rb(dc->state.bg));
    gfx_textn(s,x,y,str,n,f,swap_rb(dc->state.fg));
}
static int draw_text(kwin_vm *vm,surf_t *s,context *dc,font_t *f,char *text,int n,u64 addr,u32 fmt) {
    enum { CENTER=1,RIGHT=2,VCENTER=4,BOTTOM=8,WORDBREAK=16,SINGLE=32,
           NOCLIP=256,CALCRECT=1024,NOPREFIX=2048 };
    win_rect v;
    if (!kwin_vm_read(vm,&v,addr,sizeof v) || !coords(v.l,v.t) || !coords(v.r,v.b) ||
        (fmt&~(u32)(CENTER|RIGHT|VCENTER|BOTTOM|WORDBREAK|SINGLE|NOCLIP|CALCRECT|NOPREFIX))) return 0;
    if (!n) return 0;
    int j=0;
    for (int i=0;i<n;++i) {
        if (!(fmt&NOPREFIX) && text[i]=='&') {
            if (i+1<n && text[i+1]=='&') ++i;
            else continue;
        }
        if ((fmt&SINGLE) && (text[i]=='\r' || text[i]=='\n')) {
            if (text[i]=='\r' && text[i+1]=='\n') ++i;
            text[j++]=' ';
        } else text[j++]=text[i];
    }
    text[j]=0; n=j;
    int line_h=font_h(f), max_w=MAX(0,v.r-v.l), y=v.t, widest=0, lines=0;
    if (fmt&SINGLE) {
        if (fmt&VCENTER) y+=(v.b-v.t-line_h)/2;
        else if (fmt&BOTTOM) y=v.b-line_h;
    }
    rect_t save=s->clip;
    if (!(fmt&NOCLIP)) s->clip=rect_isect(save,clipped(s,v));
    for (int i=0;i<n;) {
        int begin=i;
        while (i<n && text[i]!='\n' && text[i]!='\r') ++i;
        int end=i;
        if ((fmt&WORDBREAK) && !(fmt&SINGLE) && max_w && end>begin) {
            int fit=text_fit(f,text+begin,max_w);
            if (fit<end-begin) {
                int br=begin+fit;
                while (br>begin && text[br]!=' ') --br;
                if (br==begin) {
                    br=begin+fit;
                    while (br<end && text[br]!=' ') ++br;
                }
                end=i=br;
                while (i<n && text[i]==' ') ++i;
            }
        }
        if (i<n && text[i]=='\r') { ++i; if (i<n && text[i]=='\n') ++i; }
        else if (i<n && text[i]=='\n') ++i;
        int w=text_wn(f,text+begin,end-begin), x=v.l;
        if (fmt&CENTER) x+=(v.r-v.l-w)/2;
        else if (fmt&RIGHT) x=v.r-w;
        if (!(fmt&CALCRECT) && y<s->h && y+line_h>0)
            text_run(s,dc,f,text+begin,end-begin,w,x,y);
        widest=MAX(widest,w); ++lines;
        y+=line_h;
    }
    s->clip=save;
    if (fmt&CALCRECT) {
        v.r=v.l+widest; v.b=v.t+lines*line_h;
        if (!kwin_vm_write(vm,addr,&v,sizeof v)) return 0;
    } else kwg_dirty(dc->hwnd);
    return lines*line_h;
}

static u32 device_caps(int index) {
    switch (index) {
    case 2: return 1;    /* DT_RASDISPLAY */
    case 4: return (u32)((i64)screen.w*254/960);
    case 6: return (u32)((i64)screen.h*254/960);
    case 8: case 118: return (u32)screen.w;
    case 10: case 117: return (u32)screen.h;
    case 12: return 32;
    case 14: return 1;
    case 24: return UINT32_MAX;
    case 88: case 90: return 96;
    default: return 0;
    }
}
static bool fail(kwu_result *out,u32 error,u64 value) { out->error=error; out->value=value; return true; }
static bool done(kwu_result *out,u64 value) { out->value=value; return true; }

/* Rectangular regions are value-copied into DCs. Reject complex regions,
 * transformed input and unsupported combination modes, never silently
 * approximate a shape by its bounding box. */
typedef struct {
    u32 size,type,count,bytes;
    win_rect bounds,rect;
} region_data;
_Static_assert(sizeof(region_data)==48,"RGNDATAHEADER plus RECT");
static bool as_region(win_rect v,rect_t *r) {
    if (!coords(v.l,v.t) || !coords(v.r,v.b)) return false;
    int x=MIN(v.l,v.r),y=MIN(v.t,v.b);
    *r=R(x,y,MAX(v.l,v.r)-x,MAX(v.t,v.b)-y);
    if (rect_empty(*r)) *r=(rect_t){0};
    return true;
}
static win_rect bounds(rect_t r) {
    return rect_empty(r) ? (win_rect){0} : (win_rect){r.x,r.y,r.x+r.w,r.y+r.h};
}
static u32 complexity(rect_t r) { return rect_empty(r)?1:2; }
static bool region_api(kwin_vm *vm,u32 op,const u64 a[13],kwu_result *out) {
    rect_t r;
    if (op==KWG_CreateRectRgn || op==KWG_ExtCreateRegion) {
        win_rect wr={(i32)a[0],(i32)a[1],(i32)a[2],(i32)a[3]};
        if (op==KWG_ExtCreateRegion) {
            region_data data={0};
            u32 bytes=(u32)a[1];
            if (a[0] || (bytes!=32 && bytes!=sizeof data) ||
                !kwin_vm_read(vm,&data,a[2],bytes) || data.size!=32 || data.type!=1 ||
                data.count>1 || data.bytes!=data.count*16 || bytes!=32+data.bytes ||
                memcmp(&data.bounds,&data.rect,sizeof wr) ||
                (data.count && (data.rect.l>=data.rect.r || data.rect.t>=data.rect.b)))
                return fail(out,ERR_PARAMETER,0);
            wr=data.rect;
        }
        if (!as_region(wr,&r)) return fail(out,ERR_PARAMETER,0);
        u64 h=make_object((object){.type=REGION,.region=r});
        return h ? done(out,h) : fail(out,ERR_MEMORY,0);
    }
    object *o=get_object(a[0]);
    if (!o || o->type!=REGION) return fail(out,ERR_HANDLE,0);
    r=o->region;
    win_rect wr=bounds(r);
    switch (op) {
    case KWG_GetRgnBox:
        return kwin_vm_write(vm,a[1],&wr,sizeof wr) ? done(out,complexity(r)) : fail(out,ERR_ADDRESS,0);
    case KWG_GetRegionData: {
        u32 count=rect_empty(r)?0:1,bytes=32+count*16;
        region_data data={32,1,count,count*16,wr,wr};
        if (!a[2]) return done(out,bytes);
        if ((u32)a[1]<bytes) return fail(out,ERR_PARAMETER,0);
        return kwin_vm_write(vm,a[2],&data,bytes) ? done(out,bytes) : fail(out,ERR_ADDRESS,0);
    }
    case KWG_OffsetRgn: {
        i32 x=(i32)a[1],y=(i32)a[2];
        if (!coords(x,y) || !coords(wr.l+x,wr.t+y) || !coords(wr.r+x,wr.b+y))
            return fail(out,ERR_PARAMETER,0);
        if (!rect_empty(r)) { o->region.x+=x; o->region.y+=y; }
        return done(out,complexity(r));
    }
    default: return false;
    }
}

static bool describe(kwin_vm *vm,object *o,const u64 a[13],kwu_result *out) {
    i32 capacity=(i32)a[1];
    if (o->type==BITMAP) {
        int n=kwb_describe(vm,o->image,capacity,a[2]);
        return n ? done(out,(u32)n) : fail(out,ERR_PARAMETER,0);
    }
    /* LOGBRUSH and LOGPEN are both exactly 16 bytes on Win64. */
    u32 fields[4]={0};
    u32 size=sizeof fields;
    const void *value=fields;
    switch (o->type) {
    case BRUSH: fields[0]=o->hollow?1:0; fields[1]=o->color; break;
    case PEN: fields[0]=o->hollow?5:0; fields[1]=(u32)o->pen_width; fields[3]=o->color; break;
    case FONT: value=&o->logical; size=sizeof o->logical; break;
    default: return fail(out,ERR_HANDLE,0);
    }
    if (!a[2]) return done(out,size);
    if (capacity<(i32)size) return fail(out,ERR_PARAMETER,0);
    return kwin_vm_write(vm,a[2],value,size) ? done(out,size) : fail(out,ERR_ADDRESS,0);
}

/* Derive TEXTMETRIC, advances and glyph masks from the actual KamenOS
 * raster atlas, not LOGFONT requests or an invented TrueType provider.
 * Native indices are stable only across calls for these raster fonts. */
typedef struct {
    i32 height,asc,desc,internal,external,average,widest,weight,overhang,dx,dy;
} metric_base;
typedef struct {
    metric_base values;
    u16 first,last,fallback,space;
    u8 italic,underline,strikeout,pitch,charset,pad[3];
} metric_w;
typedef struct {
    metric_base values;
    u8 first,last,fallback,space,italic,underline,strikeout,pitch,charset,pad[3];
} metric_a;
_Static_assert(sizeof(metric_w)==60 && sizeof(metric_a)==56,"TEXTMETRIC ABI");
static int advance(font_t *f,int cp) {
    int w=0;
    int index=font_index(cp);
    font_raster(f,index?index:font_index('?'),&w);
    return w;
}
static bool text_metrics(kwin_vm *vm,font_t *f,u64 addr,bool wide,kwu_result *out) {
    int face,weight,pixels;
    font_attributes(f,&face,&weight,&pixels);
    metric_base m={.height=font_h(f),.asc=font_asc(f),.weight=weight,.dx=96,.dy=96};
    m.desc=m.height-m.asc;
    m.internal=MAX(0,m.height-pixels);
    int last=0;
    for (int i=1;i<=font_slots();i++) {
        int cp=font_codepoint(i),w=0;
        if (!cp || !font_raster(f,i,&w)) continue;
        last=MAX(last,cp); m.widest=MAX(w,m.widest);
    }
    static const char sample[]="abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
    m.average=(text_wn(f,sample,52)+26)/52;
    /* TMPF_FIXED_PITCH is set for a variable pitch font. No TMPF_TRUETYPE:
     * this subset has pixel masks but no hinting or SFNT tables. */
    u8 pitch=face==FACE_MONO?0x30:(face==FACE_SERIF?0x11:0x21);
    metric_w mw={m,32,(u16)last,'?',' ',0,0,0,pitch,0,{0}};
    metric_a ma={m,32,255,'?',' ',0,0,0,pitch,0,{0}};
    bool ok=wide ? kwin_vm_write(vm,addr,&mw,sizeof mw) : kwin_vm_write(vm,addr,&ma,sizeof ma);
    return ok ? done(out,1) : fail(out,ERR_ADDRESS,0);
}
static bool ansi_widths(kwin_vm *vm,font_t *f,const u64 a[13],kwu_result *out) {
    /* Windows-1252 codepoints not identical to their byte values. */
    static const u16 high[32]={
        0x20ac,'?',0x201a,0x192,0x201e,0x2026,0x2020,0x2021,
        0x2c6,0x2030,0x160,0x2039,0x152,'?',0x17d,'?',
        '?',0x2018,0x2019,0x201c,0x201d,0x2022,0x2013,0x2014,
        0x2dc,0x2122,0x161,0x203a,0x153,'?',0x17e,0x178
    };
    u32 first=(u32)a[1],last=(u32)a[2];
    if (first>last || last>255) return fail(out,ERR_PARAMETER,0);
    i32 widths[256];
    for (u32 i=first;i<=last;i++) widths[i-first]=advance(f,i>=128 && i<160 ? high[i-128] : (int)i);
    return kwin_vm_write(vm,a[3],widths,(last-first+1)*4) ? done(out,1) : fail(out,ERR_ADDRESS,0);
}
static bool unicode_ranges(kwin_vm *vm,u64 addr,kwu_result *out) {
    /* GLYPHSET header followed by sorted, non-overlapping WCRANGEs. */
    typedef struct { u16 low,count; } range;
    struct { u32 bytes,flags,glyphs,ranges; range list[512]; } result={0};
    if (font_slots()>ARRAY_LEN(result.list)) return fail(out,ERR_MEMORY,0);
    for (int i=1;i<=font_slots();i++) {
        int cp=font_codepoint(i);
        if (!cp) continue;
        u32 j=result.glyphs++;
        while (j && result.list[j-1].low>cp) {
            result.list[j]=result.list[j-1]; j--;
        }
        result.list[j]=(range){(u16)cp,1};
    }
    for (u32 j=0;j<result.glyphs;j++) {
        range *r=result.ranges ? &result.list[result.ranges-1] : NULL;
        if (r && r->low+r->count==result.list[j].low) r->count++;
        else result.list[result.ranges++]=result.list[j];
    }
    result.bytes=16+4*result.ranges;
    return !addr || kwin_vm_write(vm,addr,&result,result.bytes)
        ? done(out,result.bytes) : fail(out,ERR_ADDRESS,0);
}
static bool glyph_indices(kwin_vm *vm,const u64 a[13],kwu_result *out) {
    u32 count=(u32)a[2],flags=(u32)a[4];
    if (count>MAX_TEXT || flags>1) return fail(out,ERR_PARAMETER,UINT32_MAX);
    u16 ids[MAX_TEXT];
    if (count && !kwin_vm_read(vm,ids,a[1],count*2)) return fail(out,ERR_ADDRESS,UINT32_MAX);
    for (u32 i=0;i<count;i++) {
        int id=font_index(ids[i]);
        ids[i]=(u16)(id?id:(flags?0xffff:font_index('?')));
    }
    return !count || kwin_vm_write(vm,a[3],ids,count*2) ?
        done(out,count) : fail(out,ERR_ADDRESS,UINT32_MAX);
}
typedef struct { u32 w,h; i32 origin_x,origin_y; i16 step_x,step_y; } glyph_metrics;
_Static_assert(sizeof(glyph_metrics)==20,"GLYPHMETRICS ABI");
static bool glyph_bitmap(kwin_vm *vm,font_t *f,const u64 a[13],kwu_result *out) {
    enum { METRICS=0,BITMAP_MONO=1,GRAY2=4,GRAY4=5,GRAY8=6,INDEX=128 };
    u32 flags=(u32)a[2],format=flags&~INDEX;
    if (format!=METRICS && format!=BITMAP_MONO && format!=GRAY2 && format!=GRAY4 && format!=GRAY8)
        return fail(out,ERR_PARAMETER,UINT32_MAX);
    u32 matrix[4];
    if (!kwin_vm_read(vm,matrix,a[6],sizeof matrix) ||
        !kwin_vm_check(vm,a[3],sizeof(glyph_metrics),KWIN_VM_W))
        return fail(out,ERR_ADDRESS,UINT32_MAX);
    if (matrix[0]!=0x10000 || matrix[1] || matrix[2] || matrix[3]!=0x10000 ||
        (u32)a[1]>0xffff) return fail(out,ERR_PARAMETER,UINT32_MAX);
    int id=(flags&INDEX) ? (int)(u32)a[1] : font_index((int)(u32)a[1]);
    int w=0,h=font_h(f);
    const u8 *mask=font_raster(f,id,&w);
    if (!mask) return fail(out,ERR_PARAMETER,UINT32_MAX);
    int left=w,right=0,top=h,bottom=0;
    for (int y=0;y<h;y++) for (int x=0;x<w;x++) if (mask[y*w+x]) {
        left=MIN(left,x); top=MIN(top,y); right=MAX(right,x+1); bottom=MAX(bottom,y+1);
    }
    glyph_metrics gm={.step_x=(i16)w};
    if (right>left && bottom>top) {
        gm.w=(u32)(right-left); gm.h=(u32)(bottom-top);
        gm.origin_x=left; gm.origin_y=font_asc(f)-top;
    }
    u32 pitch=format==BITMAP_MONO ? ((gm.w+31)>>5)*4 : (gm.w+3)&~3u;
    u32 bytes=format==METRICS ? 0 : pitch*gm.h;
    if (a[5] && (u32)a[4] && bytes) {
        if ((u32)a[4]<bytes || !kwin_vm_check(vm,a[5],bytes,KWIN_VM_W) ||
            (a[5]<a[3]+sizeof gm && a[3]<a[5]+bytes)) return fail(out,ERR_PARAMETER,UINT32_MAX);
        /* Width/height are one-byte atlas fields, hence pitch <= 256. */
        for (u32 y=0;y<gm.h;y++) {
            u8 row[256]={0};
            const u8 *src=mask+((u32)top+y)*(u32)w+left;
            for (u32 x=0;x<gm.w;x++) {
                if (format==BITMAP_MONO) {
                    if (src[x]>=128) row[x/8]|=(u8)(0x80>>(x&7));
                } else {
                    u32 levels=format==GRAY2?4:(format==GRAY4?16:64);
                    row[x]=(u8)((src[x]*levels+127)/255);
                }
            }
            if (!kwin_vm_write(vm,a[5]+(u64)y*pitch,row,pitch)) return fail(out,ERR_ADDRESS,UINT32_MAX);
        }
    }
    return kwin_vm_write(vm,a[3],&gm,sizeof gm) ? done(out,bytes) : fail(out,ERR_ADDRESS,UINT32_MAX);
}

/* ETO_GLYPH_INDEX consumes the same atlas IDs returned by GetGlyphIndicesW.
 * Validate the entire run (including optional advances) before painting
 * ETO_OPAQUE or moving the current position. Never retain guest pointers. */
static bool output_text(kwin_vm *vm,surf_t *s,context *dc,font_t *f,
                        bool ext,const u64 a[13],kwu_result *out) {
    enum { OPAQUE=2,CLIPPED=4,INDEX=16,PDY=0x2000,UPDATE=1,RIGHT=2,CENTER=6,BOTTOM=8,BASELINE=24 };
    u32 opts=ext?(u32)a[3]:0,align=dc->state.align;
    u32 count=(u32)a[ext?6:4];
    u64 str=a[ext?5:3],dx=ext?a[7]:0;
    int x=(align&UPDATE)?dc->state.x:(i32)a[1];
    int y=(align&UPDATE)?dc->state.y:(i32)a[2];
    if (count>MAX_TEXT || !coords(x,y) || (opts&~(u32)(OPAQUE|CLIPPED|INDEX|PDY)) ||
        ((opts&PDY) && !dx)) return fail(out,ERR_PARAMETER,0);
    win_rect rect={0};
    if ((opts&(OPAQUE|CLIPPED)) && !kwin_vm_read(vm,&rect,a[4],sizeof rect))
        return fail(out,ERR_ADDRESS,0);
    u16 text[MAX_TEXT];
    if (count && !kwin_vm_read(vm,text,str,count*2)) return fail(out,ERR_ADDRESS,0);
    u32 stride=(opts&PDY)?2:1,bytes=count*4*stride;
    i32 *delta=NULL;
    if (dx && bytes) {
        delta=kmalloc_try(bytes);
        if (!delta) return fail(out,ERR_MEMORY,0);
        if (!kwin_vm_read(vm,delta,dx,bytes)) {
            kfree(delta);
            return fail(out,ERR_ADDRESS,0);
        }
    }
    int length=0,rise=0;
    bool skip=false;
    for (u32 i=0;i<count;i++) {
        if (skip) { text[i]=0; skip=false; continue; }
        u16 cp=text[i];
        if (opts&INDEX) {
            cp=(u16)font_codepoint(cp);
            if (!cp) goto invalid;
        } else if (cp>=0xd800 && cp<0xe000) {
            /* The raster set is BMP-only, draw one fallback for a pair. */
            if (cp<0xdc00 && i+1<count && text[i+1]>=0xdc00 && text[i+1]<0xe000) {
                if (delta) goto invalid;
                skip=true;
            }
            cp='?';
        } else if (!cp) {
            cp=' ';
        } else if (!font_index(cp)) cp='?';
        text[i]=cp;
        int ax=delta?delta[i*stride]:advance(f,cp);
        int ay=delta && stride==2?delta[i*stride+1]:0;
        if (!coords(ax,ay)) goto invalid;
        length+=ax; rise+=ay;
    }
    if ((align&UPDATE) && !coords(x+length,y+rise)) goto invalid;
    if ((align&CENTER)==CENTER) x-=length/2;
    else if (align&RIGHT) x-=length;
    if ((align&BASELINE)==BASELINE) y-=font_asc(f);
    else if (align&BOTTOM) y-=font_h(f);
    rect_t prev=s->clip;
    if (opts&CLIPPED) s->clip=rect_isect(s->clip,clipped(s,rect));
    if (opts&OPAQUE) gfx_fill(s,clipped(s,rect),swap_rb(dc->state.bg));
    if (dc->state.mode==2 && !(opts&OPAQUE)) {
        int xx=x,yy=y;
        for (u32 i=0;i<count;i++) if (text[i]) {
            int w=advance(f,text[i]),ax=delta?delta[i*stride]:w;
            gfx_fill(s,R(xx,yy,MAX(ax,w),font_h(f)),swap_rb(dc->state.bg));
            xx+=ax;
            if (delta && stride==2) yy+=delta[i*stride+1];
        }
    }
    for (u32 i=0;i<count;i++) if (text[i]) {
        int w=gfx_glyph(s,x,y,text[i],f,swap_rb(dc->state.fg));
        x+=delta?delta[i*stride]:w;
        if (delta && stride==2) y+=delta[i*stride+1];
    }
    if (align&UPDATE) { dc->state.x+=length; dc->state.y+=rise; }
    s->clip=prev;
    if (delta) kfree(delta);
    kwg_dirty(dc->hwnd);
    return done(out,1);
invalid:
    if (delta) kfree(delta);
    return fail(out,ERR_PARAMETER,0);
}

static bool dispatch(kwin_vm *vm,u32 op,const u64 a[13],kwu_result *out) {
    if (!out || !a || !vm || vm!=owner) return false;
    *out=(kwu_result){0};
    object o;
    u32 c;
    u64 h;
    switch (op) {
    case KWG_GetObjectW:
        if (!resolve(NULL,a[0],false,&o)) return fail(out,ERR_HANDLE,0);
        return describe(vm,&o,a,out);
    case KWG_CreateRectRgn: case KWG_ExtCreateRegion: case KWG_GetRegionData:
    case KWG_GetRgnBox: case KWG_OffsetRgn: return region_api(vm,op,a,out);
    case KWG_CreateBitmap: case KWG_CreateDIBitmap: {
        if (op==KWG_CreateDIBitmap && !get_dc(a[0])) return fail(out,ERR_HANDLE,0);
        kwb_image *im=kwb_from_raw(vm,a,op==KWG_CreateDIBitmap);
        if (!im) return fail(out,ERR_PARAMETER,0);
        h=make_object((object){.type=BITMAP,.image=im});
        if (!h) { kwb_delete(im); return fail(out,ERR_MEMORY,0); }
        return done(out,h);
    }
    case KWG_GdiFlush: return done(out,1); /* This renderer is synchronous. */
    case KWG_CreateCompatibleDC:
        if (a[0] && !get_dc(a[0])) return fail(out,ERR_HANDLE,0);
        h=open_dc(0);
        return h ? done(out,h) : fail(out,ERR_MEMORY,0);
    case KWG_DeleteDC: {
        context *mem=get_dc(a[0]);
        if (!mem || mem->hwnd) return fail(out,ERR_HANDLE,0);
        *mem=(context){0};
        return done(out,1);
    }
    case KWG_CreateCompatibleBitmap: case KWG_CreateDIBSection: {
        bool dib=op==KWG_CreateDIBSection;
        if ((!dib || a[0]) && !get_dc(a[0])) return fail(out,ERR_HANDLE,0);
        if (dib && (!a[1] || (u32)a[2] || !a[3] || a[4] || (u32)a[5])) return fail(out,ERR_PARAMETER,0);
        /* Reserve the handle before publishing any output pointer. */
        h=make_object((object){.type=BITMAP});
        object *bm=get_object(h);
        if (!bm) return fail(out,ERR_MEMORY,0);
        bm->image=dib ? kwb_new(vm,0,0,a[1],a[3]) : kwb_new(vm,(i32)a[1],(i32)a[2],0,0);
        if (!bm->image) { *bm=(object){0}; return fail(out,ERR_PARAMETER,0); }
        return done(out,h);
    }
    case KWG_CreateSolidBrush:
        if (a[0]&0xff000000u) return fail(out,ERR_PARAMETER,0);
        h=make_object((object){.type=BRUSH,.color=(u32)a[0]});
        return h ? done(out,h) : fail(out,ERR_MEMORY,0);
    case KWG_CreatePen:
        if (((u32)a[0]!=0 && (u32)a[0]!=5) || (u32)a[1]>1 || (a[2]&0xff000000u))
            return fail(out,ERR_PARAMETER,0);
        h=make_object((object){.type=PEN,.color=(u32)a[2],.hollow=(u32)a[0]==5,.pen_width=(i32)a[1]});
        return h ? done(out,h) : fail(out,ERR_MEMORY,0);
    case KWG_CreateFontIndirectW: {
        win_font lf;
        if (!kwin_vm_read(vm,&lf,a[0],sizeof lf)) return fail(out,ERR_ADDRESS,0);
        h=create_font(&lf);
        return h ? done(out,h) : fail(out,ERR_PARAMETER,0);
    }
    case KWG_GetStockObject:
        h=STOCK((u32)a[0]);
        return (u32)a[0]<=19 && resolve(NULL,h,false,&o) ? done(out,h) : fail(out,ERR_PARAMETER,0);
    case KWG_DeleteObject:
        return remove_object(a[0]) ? done(out,1) : fail(out,ERR_HANDLE,0);
    case KWG_GetObjectType:
        if (get_dc(a[0])) return done(out,get_dc(a[0])->hwnd ? DC : MEMDC);
        return resolve(NULL,a[0],false,&o) ? done(out,o.type) : fail(out,ERR_HANDLE,0);
    case KWG_GetSysColor: case KWG_GetSysColorBrush:
        if (!sys_color((u32)a[0],&c)) return fail(out,ERR_PARAMETER,0);
        return done(out,op==KWG_GetSysColor ? c : SYSTEM_BASE+(u32)a[0]);
    default: break;
    }
    if (!((op>=KWG_CreateSolidBrush && op<=KWG_GetCurrentPositionEx) ||
          (op>=KWG_FillRect && op<=KWG_GetSysColorBrush) ||
          (op>=KWG_CreateCompatibleDC && op<=KWG_GetGlyphOutlineW))) return false;
    context *dc=get_dc(a[0]);
    surf_t *s=target(dc);
    bool color_op=op==KWG_SetPixel || op==KWG_GetPixel || op==KWG_SetTextColor ||
        op==KWG_GetTextColor || op==KWG_SetBkColor || op==KWG_GetBkColor ||
        (op>=KWG_SetDCBrushColor && op<=KWG_GetDCPenColor);
    if (!s) return fail(out,ERR_HANDLE,(color_op || op==KWG_GetClipRgn ||
        op==KWG_SetTextAlign || op==KWG_GetGlyphOutlineW || op==KWG_GetGlyphIndicesW)?BAD_COLOR:0);
    i32 x=(i32)a[1],y=(i32)a[2];
    switch (op) {
    case KWG_GetDIBits: {
        object *bm=get_object(a[1]);
        if (!bm || bm->type!=BITMAP || in_use(a[1],NULL)) return fail(out,ERR_HANDLE,0);
        int n=kwb_readback(vm,bm->image,a);
        return n ? done(out,(u32)n) : fail(out,ERR_PARAMETER,0);
    }
    case KWG_SaveDC:
        if (dc->depth>=SAVE_LIMIT) return fail(out,ERR_MEMORY,0);
        dc->saved[dc->depth++]=dc->state;
        return done(out,dc->depth);
    case KWG_RestoreDC: {
        i32 depth=(i32)dc->depth;
        if (!x || x>depth || x< -depth) return fail(out,ERR_PARAMETER,0);
        dc->depth=(u32)(x<0 ? depth+x : x-1);
        dc->state=dc->saved[dc->depth];
        return done(out,1);
    }
    case KWG_GetClipRgn: {
        object *dest=get_object(a[1]);
        if (!dest || dest->type!=REGION) return fail(out,ERR_HANDLE,UINT32_MAX);
        if (!dc->state.limited) return done(out,0);
        dest->region=dc->state.clip;
        return done(out,1);
    }
    case KWG_SelectClipRgn: case KWG_ExtSelectClipRgn: {
        u32 mode=op==KWG_SelectClipRgn ? 5 : (u32)a[2]; /* RGN_COPY or RGN_AND */
        if (mode!=5 && mode!=1) return fail(out,ERR_PARAMETER,0);
        if (!a[1] && mode==5) {
            dc->state.limited=false;
            return done(out,2);
        }
        object *src=get_object(a[1]);
        if (!src || src->type!=REGION) return fail(out,ERR_HANDLE,0);
        dc->state.clip=(mode==1 && dc->state.limited) ?
            rect_isect(dc->state.clip,src->region) : src->region;
        dc->state.limited=true;
        return done(out,complexity(dc->state.clip));
    }
    case KWG_SetStretchBltMode:
        if (x!=3) return fail(out,ERR_PARAMETER,0); /* COLORONCOLOR only */
        return done(out,3);
    case KWG_GetStretchBltMode: return done(out,3);
    case KWG_IntersectClipRect: {
        rect_t r;
        if (!as_region((win_rect){x,y,(i32)a[3],(i32)a[4]},&r)) return fail(out,ERR_PARAMETER,0);
        dc->state.clip=dc->state.limited?rect_isect(dc->state.clip,r):r;
        dc->state.limited=true;
        return done(out,complexity(rect_isect(s->clip,r)));
    }
    case KWG_GetClipBox: {
        rect_t r=s->clip;
        win_rect wr=rect_empty(r)?(win_rect){0}:(win_rect){r.x,r.y,r.x+r.w,r.y+r.h};
        if (!kwin_vm_write(vm,a[1],&wr,sizeof wr)) return fail(out,ERR_ADDRESS,0);
        return done(out,rect_empty(r)?1:2);
    }
    case KWG_BitBlt: case KWG_StretchBlt: {
        context *src=get_dc(a[5]);
        if (!src) return fail(out,ERR_HANDLE,0);
        if (src!=dc && !kwb_sync(vm,image(src),false)) return fail(out,ERR_ADDRESS,0);
        if (!kwb_blit(s,target(src),op==KWG_StretchBlt,a)) return fail(out,ERR_PARAMETER,0);
        break;
    }
    case KWG_StretchDIBits: {
        int n=kwb_dib(vm,s,a);
        if (!n) return fail(out,ERR_PARAMETER,0);
        kwg_dirty(dc->hwnd);
        return done(out,(u32)n);
    }
    case KWG_SetTextColor: case KWG_GetTextColor: case KWG_SetBkColor: case KWG_GetBkColor:
    case KWG_SetDCBrushColor: case KWG_GetDCBrushColor: case KWG_SetDCPenColor: case KWG_GetDCPenColor: {
        u32 *slot=(op==KWG_SetTextColor || op==KWG_GetTextColor) ? &dc->state.fg :
            (op==KWG_SetBkColor || op==KWG_GetBkColor) ? &dc->state.bg :
            (op==KWG_SetDCBrushColor || op==KWG_GetDCBrushColor) ? &dc->state.brush_color : &dc->state.pen_color;
        u32 old=*slot;
        if (op==KWG_SetTextColor || op==KWG_SetBkColor || op==KWG_SetDCBrushColor || op==KWG_SetDCPenColor) {
            if (a[1]&0xff000000u) return fail(out,ERR_PARAMETER,BAD_COLOR);
            *slot=(u32)a[1];
        }
        return done(out,old);
    }
    case KWG_SetBkMode: {
        if (x!=1 && x!=2) return fail(out,ERR_PARAMETER,0);
        u32 old=dc->state.mode; dc->state.mode=(u32)x;
        return done(out,old);
    }
    case KWG_GetBkMode: return done(out,dc->state.mode);
    case KWG_GetDeviceCaps: return done(out,device_caps(x));
    case KWG_GetCurrentObject: case KWG_SelectObject: {
        if (op==KWG_SelectObject && !resolve(dc,a[1],false,&o)) return fail(out,ERR_HANDLE,0);
        u64 *slot=selected(dc,op==KWG_SelectObject?o.type:(u32)a[1]);
        if (!slot) return fail(out,ERR_PARAMETER,0);
        h=*slot;
        if (op==KWG_SelectObject && h!=a[1]) {
            if (o.type==BITMAP) {
                if (a[1]!=EMPTY_BMP && in_use(a[1],dc)) return fail(out,ERR_PARAMETER,0);
                dc->state.limited=false;
            }
            *slot=a[1];
        }
        return done(out,h);
    }
    case KWG_FillRect: case KWG_FrameRect: case KWG_InvertRect: case KWG_Rectangle: {
        win_rect v;
        if (op==KWG_Rectangle) v=(win_rect){x,y,(i32)a[3],(i32)a[4]};
        else if (!kwin_vm_read(vm,&v,a[1],sizeof v)) return fail(out,ERR_ADDRESS,0);
        rect_t r=clipped(s,v);
        if (op==KWG_InvertRect) invert(s,r);
        else {
            object pen={0};
            if (!resolve(dc,op==KWG_Rectangle?dc->state.brush:a[2],op!=KWG_Rectangle,&o) || o.type!=BRUSH)
                return fail(out,ERR_HANDLE,0);
            if (op==KWG_Rectangle && (!resolve(dc,dc->state.pen,false,&pen) || pen.type!=PEN))
                return fail(out,ERR_HANDLE,0);
            if (!rect_empty(r)) {
                if (!o.hollow) {
                    if (op==KWG_FrameRect) outline(s,r,swap_rb(o.color));
                    else gfx_fill(s,r,swap_rb(o.color));
                }
                if (op==KWG_Rectangle && !pen.hollow) outline(s,r,swap_rb(pen.color));
            }
        }
        break;
    }
    case KWG_SetPixel: case KWG_SetPixelV: case KWG_GetPixel: {
        if (!in_bounds(s,x,y) || (op!=KWG_GetPixel && (a[3]&0xff000000u)))
            return fail(out,ERR_PARAMETER,op==KWG_SetPixelV?0:BAD_COLOR);
        u32 *pixel=&s->px[(size_t)y*s->w+x];
        if (op==KWG_GetPixel) return done(out,swap_rb(*pixel));
        *pixel=0xff000000u|swap_rb((u32)a[3]);
        kwg_dirty(dc->hwnd);
        return done(out,op==KWG_SetPixelV?1:(u32)a[3]);
    }
    case KWG_MoveToEx: case KWG_GetCurrentPositionEx: {
        win_point xy={dc->state.x,dc->state.y};
        if (op==KWG_MoveToEx && !coords(x,y)) return fail(out,ERR_PARAMETER,0);
        if ((op==KWG_GetCurrentPositionEx || a[3]) &&
            !kwin_vm_write(vm,op==KWG_GetCurrentPositionEx?a[1]:a[3],&xy,sizeof xy))
            return fail(out,ERR_ADDRESS,0);
        if (op==KWG_MoveToEx) { dc->state.x=x; dc->state.y=y; }
        return done(out,1);
    }
    case KWG_LineTo:
        if (!coords(x,y)) return fail(out,ERR_PARAMETER,0);
        if (!resolve(dc,dc->state.pen,false,&o) || o.type!=PEN) return fail(out,ERR_HANDLE,0);
        if (!o.hollow) line(s,dc->state.x,dc->state.y,x,y,swap_rb(o.color));
        dc->state.x=x; dc->state.y=y;
        break;
    case KWG_SetTextAlign: {
        u32 flags=(u32)a[1];
        if ((flags&~31u) || (flags&6)==4 || (flags&24)==16) return fail(out,ERR_PARAMETER,UINT32_MAX);
        u32 prev=dc->state.align;
        dc->state.align=flags;
        return done(out,prev);
    }
    case KWG_GetFontUnicodeRanges: return unicode_ranges(vm,a[1],out);
    case KWG_GetGlyphIndicesW: return glyph_indices(vm,a,out);
    case KWG_GetCharWidth32A: case KWG_GetGlyphOutlineW:
    case KWG_GetTextMetricsW: case KWG_GetTextMetricsA:
    case KWG_ExtTextOutW: case KWG_TextOutW:
        if (!resolve(dc,dc->state.font,false,&o) || o.type!=FONT) return fail(out,ERR_HANDLE,0);
        if (op==KWG_GetCharWidth32A) return ansi_widths(vm,o.font,a,out);
        if (op==KWG_GetGlyphOutlineW) return glyph_bitmap(vm,o.font,a,out);
        if (op==KWG_GetTextMetricsW || op==KWG_GetTextMetricsA)
            return text_metrics(vm,o.font,a[1],op==KWG_GetTextMetricsW,out);
        return output_text(vm,s,dc,o.font,op==KWG_ExtTextOutW,a,out);
    case KWG_GetTextExtentPoint32W: case KWG_DrawTextW: {
        char text[3*MAX_TEXT+1];
        int n;
        if (!resolve(dc,dc->state.font,false,&o) || o.type!=FONT) return fail(out,ERR_HANDLE,0);
        if (!read_text(vm,a[1],y,op==KWG_DrawTextW,text,&n)) return fail(out,ERR_ADDRESS,0);
        if (op==KWG_DrawTextW) {
            int v=draw_text(vm,s,dc,o.font,text,n,a[3],(u32)a[4]);
            return (v || !n) ? done(out,(u32)v) : fail(out,ERR_PARAMETER,0);
        }
        win_point size={text_wn(o.font,text,n),font_h(o.font)};
        return kwin_vm_write(vm,a[3],&size,sizeof size) ? done(out,1) : fail(out,ERR_ADDRESS,0);
    }
    default: return false;
    }
    kwg_dirty(dc->hwnd);
    return done(out,1);
}

/* Drawing and GetPixel respect the calling HDC's update region. Backing
 * surfaces may move on resize; resolve per call and restore clipping even
 * after a failed guest read. Other open DCs never inherit this rectangle. */
bool kwg_call(kwin_vm *vm,u32 op,const u64 a[13],kwu_result *out) {
    if (!out || !a || !vm || vm!=owner) return false;
    bool draw;
    switch (op) {
    case KWG_FillRect: case KWG_FrameRect: case KWG_InvertRect: case KWG_Rectangle:
    case KWG_SetPixel: case KWG_SetPixelV: case KWG_LineTo: case KWG_TextOutW: case KWG_ExtTextOutW:
    case KWG_BitBlt: case KWG_StretchBlt: case KWG_StretchDIBits: draw=true; break;
    case KWG_DrawTextW: draw=!(a[4]&1024); break; /* DT_CALCRECT */
    case KWG_GetPixel: case KWG_IntersectClipRect: case KWG_GetClipBox: draw=false; break;
    default: return dispatch(vm,op,a,out);
    }
    context *dc=get_dc(a[0]);
    surf_t *s=target(dc);
    if (!s) return dispatch(vm,op,a,out);
    kwb_image *im=image(dc);
    if (im && (draw || op==KWG_GetPixel) && !kwb_sync(vm,im,false)) {
        *out=(kwu_result){0};
        return fail(out,ERR_ADDRESS,op==KWG_GetPixel || op==KWG_SetPixel ? BAD_COLOR : 0);
    }
    rect_t saved=s->clip;
    if (dc->updating) s->clip=rect_isect(saved,dc->update);
    if (dc->state.limited) s->clip=rect_isect(s->clip,dc->state.clip);
    bool ok=dispatch(vm,op,a,out);
    s->clip=saved;
    if (ok && !out->error && draw && im && !kwb_sync(vm,im,true))
        return fail(out,ERR_ADDRESS,op==KWG_SetPixel?BAD_COLOR:0);
    return ok;
}
