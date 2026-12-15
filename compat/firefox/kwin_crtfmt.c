/* Win64 UCRT argument-list formatter for Firefox's initial C locale. Format
 * and arguments are untrusted guest data; all output is produced privately
 * and checked for destination overlap before a single guest write. */
#include "kwin_crtfmt.h"
#include "kwin_crtbytes.h"
#include "kwin_guest_overlap.h"
#define STDIO "api-ms-win-crt-stdio-l1-1-0.dll"
#define DEF(name,id,count,lib) {#name,lib,id,count},
static const struct kcrt_contract ops[]={ KWIN_CRTFMT_APIS(DEF) };
#undef DEF
#define LIM KWIN_CRTFMT_LIMIT
#define ARGS KWIN_CRTFMT_ARGS
#define PG KWIN_VM_PAGE_SIZE
enum { LEGACY_END=1, STANDARD=2, LEGACY_WIDE=4, LEGACY_MSVCRT=8,
       THREE_EXPONENTS=16, STANDARD_ROUND=32 };
struct input_range { u64 va; u32 bytes; };
struct kwin_crtfmt_bank {
    u16 format[LIM+1],string[LIM+1],out[LIM+1];
    u8 bytes[LIM+1];
    struct input_range ranges[ARGS+2u];
};
struct writer {
    const kwin_vm *vm;
    struct kwin_crtfmt_bank *bank;
    u64 list;
    u32 nr,argc,used,options;
    bool wide;
};
enum type_size { NORMAL,SHORT,CHAR,LONG,LLONG,POINTER,WIDE };
struct spec { enum type_size type; u32 width,precision; bool left,zero,alternate,plus,blank,prec; };

bool kwin_crtfmt_op(u64 op) { return kcrt_lookup(ops,ARRAY_LEN(ops),op)!=NULL; }
u64 kwin_crtfmt_import(const struct kwin_crtfmt *s,const char *dll,const char *name,u16 ordinal) {
    return s && s->bank?kcrt_import(ops,ARRAY_LEN(ops),s->owner,dll,name,ordinal):0;
}
bool kwin_crtfmt_enable(struct kwin_crtfmt *s,kwin_vm *vm) {
    if (!s || s->owner || s->bank || !vm || kwin_vm_cr3(vm)) return false;
    for (u32 j=0;j<ARRAY_LEN(ops);j++) if (!kcrt_exact(vm,ops[j].op)) return false;
    struct kwin_crtfmt_bank *b=kmalloc_try(sizeof *b);
    if (!b) return false;
    memset(b,0,sizeof *b);
    *s=(struct kwin_crtfmt){.owner=vm,.bank=b};
    return true;
}
void kwin_crtfmt_release(struct kwin_crtfmt *s) {
    if (!s) return;
    if (s->bank) {
        volatile u8 *ptr=(volatile u8 *)s->bank;
        for (u32 i=0;i<sizeof *s->bank;i++) ptr[i]=0;
        kfree(s->bank);
    }
    *s=(struct kwin_crtfmt){0};
}

static bool track(struct writer *w,u64 va,u32 bytes) {
    if (!bytes) return true;
    if (w->nr>=ARRAY_LEN(w->bank->ranges)) return false;
    w->bank->ranges[w->nr++]=(struct input_range){va,bytes};
    return true;
}
/* Read no more than the precision or first terminator. Do not speculatively
 * cross the page following a complete string. A precision may intentionally
 * cut off a non-terminated input. Preserve raw narrow bytes losslessly. */
static bool text(struct writer *w,u64 va,bool wide,u16 *out,u32 cap,bool clipped,u32 *len) {
    u8 data[256];
    const u32 unit=wide?2u:1u;
    if (!va || cap>LIM) return false;
    for (u32 i=0;i<cap;) {
        const u64 pos=va+unit*i;
        u32 n=MIN((cap-i)*unit,(u32)MIN(sizeof data,PG-(pos&(PG-1))));
        if (wide) n=n==1?2:n&~1u;
        if (!kwin_vm_read(w->vm,data,pos,n)) return false;
        for (u32 j=0;j<n;j+=unit) {
            const u16 ch=wide?kd16(data+j):kcrt_decode1252(data[j]);
            out[i]=ch;
            if (!ch) { *len=i; return track(w,va,(i+1)*unit); }
            ++i;
        }
    }
    if (!clipped) return false;
    *len=cap; out[cap]=0;
    return track(w,va,cap*unit);
}
static bool arg(struct writer *w,u64 *value) {
    if (!w->list || (w->list&7) || w->argc>=ARGS ||
        !kwin_vm_read(w->vm,value,w->list+8u*w->argc,8)) return false;
    ++w->argc;
    return true;
}
static bool emit(struct writer *w,u16 ch,u32 count) {
    if (count>LIM-w->used) return false;
    while (count--) w->bank->out[w->used++]=ch;
    return true;
}
static bool digits(const u16 **cur,u32 *value) {
    const u16 *s=*cur;
    u32 x=0;
    while (*s>='0' && *s<='9') {
        x=10u*x+(u32)*s-'0';
        if (x>LIM) return false;
        ++s;
    }
    *cur=s; *value=x;
    return true;
}
static bool parse(struct writer *w,const u16 **cur,struct spec *q) {
    const u16 *s=*cur;
    for (;;) {
        if (*s=='-') q->left=true;
        else if (*s=='0') q->zero=true;
        else if (*s=='#') q->alternate=true;
        else if (*s=='+') q->plus=true;
        else if (*s==' ') q->blank=true;
        else break;
        ++s;
    }
    if (*s=='*') {
        u64 v; if (!arg(w,&v)) return false;
        q->width=(u32)v;
        if (q->width>>31) { q->left=true; q->width=0u-q->width; }
        if (q->width>LIM) return false;
        ++s;
    } else if (!digits(&s,&q->width)) return false;
    if (*s=='.') {
        ++s; q->prec=true;
        if (*s=='*') {
            u64 v; if (!arg(w,&v)) return false;
            q->precision=(u32)v;
            if (q->precision>>31) { q->prec=false; q->precision=0; }
            if (q->precision>LIM) return false;
            ++s;
        } else if (!digits(&s,&q->precision)) return false;
    }
    if (*s=='h') { ++s; q->type=SHORT; if (*s=='h') { ++s; q->type=CHAR; } }
    else if (*s=='l') { ++s; q->type=LONG; if (*s=='l') { ++s; q->type=LLONG; } }
    else if (*s=='j') { ++s; q->type=LLONG; }
    else if (*s=='z' || *s=='t') { ++s; q->type=POINTER; }
    else if (*s=='w') { ++s; q->type=WIDE; }
    else if (*s=='I') {
        ++s;
        if (s[0]=='3' && s[1]=='2') { s+=2; q->type=LONG; }
        else if (s[0]=='6' && s[1]=='4') { s+=2; q->type=LLONG; }
        else q->type=POINTER;
    }
    *cur=s;
    return *s!=0;
}
static bool number(struct writer *w,const struct spec *q,u16 conv,u64 value) {
    const bool pointer=conv=='p';
    const bool sign=conv=='d' || conv=='i';
    const bool upper=pointer || conv=='X';
    const u32 radix=conv=='o'?8u:conv=='x' || upper?16u:10u;
    if (q->type==WIDE || (pointer && q->type!=NORMAL)) return false;
    const u32 bits=pointer || q->type==POINTER || q->type==LLONG?64u:
        q->type==SHORT?16u:q->type==CHAR?8u:32u; /* LLP64 */
    const u64 mask=UINT64_MAX>>(64u-bits);
    value&=mask;
    const bool minus=sign && (value>>(bits-1));
    if (minus) value=(0-value)&mask;
    const bool nonzero=!!value;
    const char *alphabet=upper?"0123456789ABCDEF":"0123456789abcdef";
    u8 reversed[24]; u32 n=0;
    if (value || !q->prec || q->precision || pointer) {
        do { reversed[n++]=(u8)alphabet[value%radix]; value/=radix; } while (value);
    }
    u32 min=pointer?16u:q->precision;
    if (q->alternate && radix==8 && (!n || reversed[n-1]!='0') && min<=n) min=n+1;
    const bool hex=q->alternate && radix==16 && nonzero;
    const u16 prefix=!sign?0:minus?'-':q->plus?'+':q->blank?' ':0;
    const u32 total=MAX(min,n)+(hex?2u:0u)+(prefix?1u:0u);
    u32 pad=q->width>total?q->width-total:0;
    const bool zeros=q->zero && !q->left && !q->prec && !pointer;
    if (!q->left && !zeros && !emit(w,' ',pad)) return false;
    if (prefix && !emit(w,prefix,1)) return false;
    if (hex && (!emit(w,'0',1) || !emit(w,upper?'X':'x',1))) return false;
    if (zeros && !emit(w,'0',pad)) return false;
    if (min>n && !emit(w,'0',min-n)) return false;
    while (n) if (!emit(w,reversed[--n],1)) return false;
    return !q->left || emit(w,' ',pad);
}
static bool characters(struct writer *w,const struct spec *q,u16 conv,u64 value) {
    const bool str=conv=='s' || conv=='S';
    bool wide;
    if (q->type==SHORT) wide=false;
    else if (q->type==LONG || q->type==WIDE) wide=true;
    else if (q->type!=NORMAL) return false;
    else wide=(conv=='S' || conv=='C') != (w->wide && !!(w->options&LEGACY_WIDE));
    u16 *buf=w->bank->string;
    u32 n=1;
    if (!str) buf[0]=wide?(u16)value:kcrt_decode1252((u8)value);
    else if (!value) {
        static const u16 nullstr[]={'(','n','u','l','l',')',0};
        n=q->prec?MIN(6u,q->precision):6u;
        memcpy(buf,nullstr,2u*n);
    } else if (!text(w,value,wide,buf,q->prec?q->precision:LIM,q->prec,&n)) return false;
    const u32 pad=q->width>n?q->width-n:0;
    if (!q->left && !emit(w,' ',pad)) return false;
    if (n>LIM-w->used) return false;
    memcpy(w->bank->out+w->used,buf,n*2u); w->used+=n;
    return !q->left || emit(w,' ',pad);
}
static bool render(struct writer *w,u64 format) {
    u32 n=0;
    if (!text(w,format,w->wide,w->bank->format,LIM,false,&n)) return false;
    const u16 *s=w->bank->format;
    while (*s) {
        if (*s!='%') { if (!emit(w,*s++,1)) return false; continue; }
        ++s;
        if (*s=='%') { if (!emit(w,'%',1)) return false; ++s; continue; }
        struct spec q={0};
        u64 value;
        if (!parse(w,&s,&q) || !arg(w,&value)) return false;
        const u16 conv=*s++;
        switch (conv) {
        case 'd': case 'i': case 'u': case 'o': case 'x': case 'X': case 'p':
            if (!number(w,&q,conv,value)) return false;
            break;
        case 's': case 'S': case 'c': case 'C':
            if (!characters(w,&q,conv,value)) return false;
            break;
        default: return false; /* including %n, FP and positional arguments */
        }
    }
    if (!track(w,w->list,8u*w->argc)) return false;
    w->bank->out[w->used]=0;
    if (!w->wide) for (u32 i=0;i<=w->used;i++)
        if (!kcrt_encode1252(w->bank->out[i],w->bank->bytes+i)) return false;
    return true;
}
static bool prepare(struct writer *w,struct kwin_crtfmt *s,const struct kwin_process *p,
                    const struct kwin_crtstrings *crt,bool wide,u64 options,
                    u64 format,u64 locale,u64 list) {
    if (!s || !s->bank || !s->owner || !p || p->vm!=s->owner ||
        !kwin_process_ready(p) || !crt || crt->owner!=p->vm || !crt->initial_locale ||
        locale || (options&~UINT64_C(0x3f)) || (options&3)==3) return false;
    *w=(struct writer){.vm=s->owner,.bank=s->bank,.wide=wide,.options=(u32)options,.list=list};
    return render(w,format);
}
bool kwin_crtfmt_text(struct kwin_crtfmt *s,const struct kwin_process *p,
                      const struct kwin_crtstrings *crt,bool wide,u64 options,
                      u64 format,u64 locale,u64 list,const void **bytes,u32 *units) {
    struct writer w;
    if (!bytes || !units || !prepare(&w,s,p,crt,wide,options,format,locale,list)) return false;
    *bytes=wide?(const void *)w.bank->out:(const void *)w.bank->bytes;
    *units=w.used;
    return true;
}
static bool store(struct writer *w,kwin_vm *vm,struct regs *r,u64 dst,u64 size,u64 maximum,
                  bool secure,bool bounded) {
    const u32 unit=w->wide?2u:1u;
    const bool standard=(w->options&STANDARD)!=0,legacy=(w->options&LEGACY_END)!=0;
    u32 count=w->used;
    bool nul=true;
    r->rax=count;
    if (secure) {
        if (bounded && !maximum && !dst && !size) { r->rax=0; return true; }
        if (!dst || !size) return false;
        if (bounded && maximum<size && count>maximum) {
            count=(u32)maximum; r->rax=UINT32_MAX;
        } else if (count>=size) {
            if (!bounded || maximum!=UINT64_MAX) return false;
            count=(u32)size-1; r->rax=UINT32_MAX;
        }
    } else if (!size) {
        if (!dst || standard) return true;
        r->rax=legacy && !count?0:UINT32_MAX;
        return true;
    } else if (!dst) return false;
    else if (legacy && count>=size) {
        if (count>size) r->rax=UINT32_MAX;
        count=(u32)size; nul=false;
    } else if (count>=size) {
        count=(u32)size-1;
        if (!standard) r->rax=UINT32_MAX-1u;
    }
    const u32 length=(count+(u32)nul)*unit;
    if (!length) return true;
    if (!kwin_vm_check(vm,dst,length,KWIN_VM_W) ||
        kwin_guest_intersects(vm,dst,length,r->rsp,40)) return false;
    for (u32 i=0;i<w->nr;i++) {
        const struct input_range *q=w->bank->ranges+i;
        if (kwin_guest_intersects(vm,dst,length,q->va,q->bytes)) return false;
    }
    if (nul) { w->bank->out[count]=0; w->bank->bytes[count]=0; }
    const void *buf=w->wide?(const void *)w->bank->out:(const void *)w->bank->bytes;
    return kwin_vm_write(vm,dst,buf,length);
}
bool kwin_crtfmt_call(struct kwin_crtfmt *s,struct kwin_process *p,
                      struct kwin_crtstrings *crt,struct regs *r) {
    if (!s || !p || !s->owner || s->owner!=p->vm || !r || (r->cs&3)!=3) return false;
    const struct kcrt_contract *e=kcrt_lookup(ops,ARRAY_LEN(ops),r->rax);
    u64 a[12];
    if (!e || !kcrt_exact(p->vm,e->op) || !kwin_invoke_args(p->vm,r,e->argc,a)) return false;
    const bool bounded=e->argc==7;
    const bool secure=bounded || e->op==KFMT___stdio_common_vsprintf_s;
    const bool wide=e->op==KFMT___stdio_common_vswprintf || e->op==KFMT___stdio_common_vsnwprintf_s;
    struct writer w;
    if (!prepare(&w,s,p,crt,wide,a[0],a[3+bounded],a[4+bounded],a[5+bounded])) return false;
    return store(&w,p->vm,r,a[1],a[2],a[3],secure,bounded);
}
