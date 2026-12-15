/* Win64 CRT startup arguments and integer conversion. No PE writes, locale
 * switching, callbacks, host process data, shell or wildcard enumeration.
 * Only the trusted command-line snapshot from kwin_startup_pack is parsed. */
#include "kwin_crtargs.h"
#include "kwin_crtbytes.h"
#include "../dll/kwin_bytes.h"

#define RW (KWIN_VM_R|KWIN_VM_W)
#define RX (KWIN_VM_R|KWIN_VM_X)
#define ARG_LIB_RUNTIME "api-ms-win-crt-runtime-l1-1-0.dll"
#define ARG_LIB_CONVERT "api-ms-win-crt-convert-l1-1-0.dll"
#define ERR_RANGE 34
#define PG KWIN_VM_PAGE_SIZE
#define BASE KWIN_CRTARG_BASE
#define COUNT_VA BASE
#define AV_VA (BASE+8u)
#define WAV_VA (BASE+16u)
#define AV_PTRS (BASE+64u)
#define WAV_PTRS (AV_PTRS+8u*(KWIN_STARTUP_MAX_ARGS+2u))
#define AV_DATA (BASE+2*PG)
#define WAV_DATA (BASE+10*PG)
_Static_assert(WAV_PTRS+8u*(KWIN_STARTUP_MAX_ARGS+2u)<=AV_DATA,"bounded vectors");
_Static_assert(WAV_DATA+65536u==BASE+KWIN_CRTARG_BYTES,"bounded strings");
struct entry { const char *name,*dll; u32 op,argc; };
static const struct entry ops[]={
#define DEF(name,id,count,lib) {#name,ARG_LIB_##lib,id,count},
    KWIN_CRTARG_APIS(DEF)
#undef DEF
};
static const struct entry *entry_for(u64 op) {
    for (u32 j=0;j<ARRAY_LEN(ops);j++)
        if (ops[j].op==op) return &ops[j];
    return NULL;
}
bool kwin_crtargs_op(u64 op) { return entry_for(op)!=NULL; }
bool kwin_crtargs_enable(struct kwin_crtargs *s,kwin_vm *vm) {
    if (!s || s->owner || s->configured || !vm || kwin_vm_cr3(vm)) return false;
    for (u32 j=0;j<ARRAY_LEN(ops);j++) if (!kcrt_exact(vm,ops[j].op)) return false;
    if (!kwin_vm_map(vm,BASE,KWIN_CRTARG_BYTES,RW,NULL,0)) return false;
    s->owner=vm;
    return true;
}
u64 kwin_crtargs_import(const struct kwin_crtargs *s,const char *dll,
                         const char *name,u16 ordinal) {
    if (!s || !s->owner || !dll || !name || ordinal) return 0;
    for (u32 j=0;j<ARRAY_LEN(ops);j++) {
        const struct entry *e=&ops[j];
        if (!strcmp(e->name,name) && !strcasecmp(e->dll,dll) && kcrt_exact(s->owner,e->op))
            return kwin_invoke_address(e->op);
    }
    return 0;
}
struct output {
    kwin_vm *vm;
    bool wide;
    u64 data,vector;
    u32 done,used;
    u8 bytes[256];
};
static bool flush(struct output *w) {
    if (w->used && w->vm && !kwin_vm_write(w->vm,w->data+w->done,w->bytes,w->used))
        return false;
    w->done+=w->used;
    w->used=0;
    return true;
}
static bool put(struct output *w,u16 c) {
    if (w->used==sizeof w->bytes && !flush(w)) return false;
    if (w->done+w->used>=(w->wide?65536u:32768u)) return false;
    if (w->wide) {
        w->bytes[w->used++]=(u8)c;
        w->bytes[w->used++]=(u8)(c>>8);
    } else {
        if (!kcrt_encode1252(c,&w->bytes[w->used])) return false;
        ++w->used;
    }
    return true;
}
/* Both passes operate on immutable trusted bytes. argc and vector pointers
 * are published last. The canonical packer quotes the path and every tail
 * argument. Only the tail uses Microsoft's special slash-before-quote rule. */
static bool parse(kwin_vm *vm,const u8 *cmd,u32 units,const u8 *path,u32 path_units,
                  bool wide,bool expand,u32 *argc) {
    struct output w={.vm=vm,.wide=wide,.data=wide?WAV_DATA:AV_DATA,
                     .vector=wide?WAV_PTRS:AV_PTRS};
    u32 i=0,n=0;
    while (i<units) {
        if (n>KWIN_STARTUP_MAX_ARGS || kd16(cmd+2*i)!='"') return false;
        ++i;
        const u64 pointer=w.data+w.done+w.used;
        if (vm && !kwin_vm_write(vm,w.vector+8u*n,&pointer,8)) return false;
        if (!n) {
            if (!path_units || path_units>=units-i || memcmp(cmd+2*i,path,2u*path_units))
                return false;
            for (u32 j=0;j<path_units;j++) {
                const u16 c=kd16(cmd+2u*i++);
                if (!c || c=='"' || !put(&w,c)) return false;
            }
            if (kd16(cmd+2u*i++)!='"') return false;
        } else {
            for (;;) {
                u32 slashes=0;
                while (i<units && kd16(cmd+2*i)=='\\') { ++i; ++slashes; }
                if (i>=units) return false;
                const u16 c=kd16(cmd+2u*i++);
                const u32 literal=c=='"'?slashes/2:slashes;
                for (u32 j=0;j<literal;j++) if (!put(&w,'\\')) return false;
                if (c=='"' && !(slashes&1)) break;
                if (!c || (expand && (c=='*' || c=='?')) || !put(&w,c)) return false;
            }
        }
        if (!put(&w,0)) return false;
        ++n;
        if (i<units && (kd16(cmd+2u*i++)!=' ' || i==units)) return false;
    }
    const u64 end=0;
    if (!n || !flush(&w) || (vm && !kwin_vm_write(vm,w.vector+8u*n,&end,8))) return false;
    *argc=n;
    return true;
}
static bool text(const struct kwin_process *p,u32 field,u64 base,const u8 **buf,u32 *units) {
    const struct kwin_startup_layout *l=&p->layout;
    const u64 params=l->params-l->teb, offset=base-l->teb;
    if (params>l->bytes || field+16u>l->bytes-params || offset>l->bytes) return false;
    const u8 *item=p->snapshot+params+field;
    u32 bytes=kd16(item),cap=kd16(item+2);
    if (!bytes || (bytes&1u) || cap!=bytes+2u || kd64(item+8)!=base ||
        cap>l->bytes-offset || kd16(p->snapshot+offset+bytes)) return false;
    *buf=p->snapshot+offset; *units=bytes/2;
    return true;
}
static bool configure(struct kwin_crtargs *s,const struct kwin_process *p,u32 mode,bool wide) {
    if (!mode) return true; /* _crt_argv_no_arguments */
    if (mode>2) return false;
    const u8 *cmd,*path;
    u32 units,path_units,count,written;
    if (!text(p,0x70,p->layout.command_line,&cmd,&units) ||
        !text(p,0x60,p->layout.image_path,&path,&path_units) ||
        !parse(NULL,cmd,units,path,path_units,wide,mode==2,&count) ||
        !kwin_vm_check(s->owner,BASE,KWIN_CRTARG_BYTES,RW) ||
        !parse(s->owner,cmd,units,path,path_units,wide,mode==2,&written) ||
        count!=written) return false;
    const u64 vector=wide?WAV_PTRS:AV_PTRS;
    if (!kwin_vm_write(s->owner,wide?WAV_VA:AV_VA,&vector,8) ||
        !kwin_vm_write(s->owner,COUNT_VA,&count,4)) return false;
    s->configured|=wide?2u:1u;
    return true;
}

/* Integer conversion is C-locale only. No host strtol or wchar_t. Read
 * only the next required guest character. The end pointer is written after
 * the complete scan, including any digits after arithmetic overflow. */
struct input {
    const kwin_vm *vm;
    u64 address;
    u32 pos,unit,cursor,valid;
    u8 cache[256];
};
static bool next(struct input *s,u16 *c) {
    if (s->cursor==s->valid) {
        if (s->pos>=KWIN_CRT_SCAN_BYTES) return false;
        const u64 at=s->address+s->pos;
        const u32 page=(u32)(PG-(at&(PG-1)));
        u32 n=MIN(page,MIN(KWIN_CRT_SCAN_BYTES-s->pos,(u32)sizeof s->cache));
        if (s->unit==2) n=n==1?2:n&~1u;
        if (!kwin_vm_read(s->vm,s->cache,at,n)) return false;
        s->cursor=0;
        s->valid=n;
    }
    const u8 *ptr=s->cache+s->cursor;
    *c=s->unit==2?kd16(ptr):*ptr;
    s->cursor+=s->unit;
    s->pos+=s->unit;
    /* Other wide digit alphabets require the Windows NLS digit table. */
    return s->unit==1 || *c<128;
}
static u32 digit(u16 c) {
    if (c>='0' && c<='9') return c-'0';
    if (c>='A' && c<='Z') return c-'A'+10u;
    if (c>='a' && c<='z') return c-'a'+10u;
    return UINT32_MAX;
}
static bool number(struct kwin_crtstrings *crt,const struct kwin_process *p,u32 op,
                   const u64 *a,u64 *out) {
    const bool simple=op==KARG_atoi || op==KARG_atol;
    const bool uns=op==KARG__strtoui64 || op==KARG_wcstoul;
    const bool big=op==KARG__strtoui64;
    const u64 end=simple?0:a[1];
    u32 base=simple?10u:(u32)a[2];
    if (!a[0] || base==1 || base>36 || (end && !kwin_vm_check(p->vm,end,8,KWIN_VM_W)))
        return false;
    struct input s={.vm=p->vm,.address=a[0],.unit=op==KARG_wcstoul?2u:1u};
    u16 c;
    do { if (!next(&s,&c)) return false; } while (c==' ' || (c>=9 && c<=13));
    const bool negative=c=='-';
    if ((negative || c=='+') && !next(&s,&c)) return false;
    bool valid=false,overflow=false;
    if ((!base || base==16) && c=='0') {
        if (!base) base=8;
        if (!next(&s,&c)) return false;
        if (c=='x' || c=='X') {
            base=16;
            if (!next(&s,&c)) return false;
            /* No silent choice between CRT revisions for malformed prefixes. */
            if (digit(c)>=base) return false;
        } else valid=true;
    }
    if (!base) base=10;
    const u64 max=uns?(big?UINT64_MAX:UINT32_MAX):
                  negative?UINT64_C(0x80000000):UINT64_C(0x7fffffff);
    const u64 cutoff=max/base,remainder=max%base;
    u64 value=0;
    for (;;) {
        const u32 d=digit(c);
        if (d>=base) break;
        valid=true;
        if (value>cutoff || (value==cutoff && d>remainder)) overflow=true;
        if (!overflow) value=value*base+d;
        if (!next(&s,&c)) return false;
    }
    const u64 stop=valid?s.address+s.pos-s.unit:s.address;
    if (overflow) {
        value=max;
        if (!kwin_crtstrings_error(crt,p,ERR_RANGE)) return false;
    }
    if (negative && (!uns || !overflow)) value=0-value;
    if (end && !kwin_vm_write(p->vm,end,&stop,8)) return false;
    *out=big?value:(u32)value;
    return true;
}
static bool format(kwin_vm *vm,const u64 *a,u64 *out) {
    const u32 radix=(u32)a[3];
    u32 value=(u32)a[0];
    const bool minus=radix==10 && (value&UINT32_C(0x80000000));
    if (radix<2 || radix>36 || !a[1] || !a[2]) return false;
    if (minus) value=0u-value;
    char chars[34];
    u32 begin=(u32)sizeof chars;
    chars[--begin]=0;
    do {
        const u32 digit_value=value%radix;
        chars[--begin]="0123456789abcdefghijklmnopqrstuvwxyz"[digit_value];
        value/=radix;
    } while (value);
    if (minus) chars[--begin]='-';
    const u32 n=(u32)sizeof chars-begin;
    if (n>a[2]) return false; /* invalid parameter path cannot resume */
    *out=0;
    return kwin_vm_write(vm,a[1],chars+begin,n);
}
bool kwin_crtargs_call(struct kwin_crtargs *s,struct kwin_process *p,
                       struct kwin_crtstrings *crt,struct regs *r) {
    if (!s || !p || !s->owner || s->owner!=p->vm || !crt || crt->owner!=p->vm ||
        !crt->initial_locale || !kwin_process_ready(p) || !r || (r->cs&3)!=3) return false;
    const struct entry *e=entry_for(r->rax);
    u64 a[12];
    if (!e || !kcrt_exact(p->vm,e->op) || !kwin_invoke_args(p->vm,r,e->argc,a)) return false;
    const u32 op=e->op;
    r->rax=0;
    switch (op) {
    case KARG___p___argc: r->rax=COUNT_VA; return true;
    case KARG___p___wargv: r->rax=WAV_VA; return true;
    case KARG__configure_wide_argv:
    case KARG__configure_narrow_argv:
        return configure(s,p,(u32)a[0],op==KARG__configure_wide_argv);
    case KARG__getpid: r->rax=p->pid; return !!p->pid;
    case KARG__ltoa_s: return format(p->vm,a,&r->rax);
    case KARG_wcstoul: case KARG__strtoui64: case KARG_atoi:
    case KARG_strtol: case KARG_atol:
        return number(crt,p,op,a,&r->rax);
    default: return false;
    }
}
