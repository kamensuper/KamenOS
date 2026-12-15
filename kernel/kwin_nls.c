/* Native language services for one KamenOS Win64 session.
 * https://learn.microsoft.com/windows/win32/api/winnls/nf-winnls-getlocaleinfoex
 * https://learn.microsoft.com/windows/win32/api/winnls/nf-winnls-getuserdefaultlocalename
 * https://learn.microsoft.com/windows/win32/api/winnls/nf-winnls-getcpinfo
 * Never consult the host machine's locale. The launch profile installs only
 * English (United States), matching its ANSI-1252 NT-string conversion.
 * Unsupported fields/locales must not fall through to plausible-looking data. */
#include "kwin_nls.h"
#include "kwin_primary.h"

enum { BAD_PARAMETER=87, SHORT=122, NO_ACCESS=998, BAD_FLAGS=1004,
       NAME_MAX_UNITS=85, CP_ANSI=0, CP_THREAD=3, US_ASCII=20127, UTF8=65001 };
#define RETURN_NUMBER 0x20000000u
#define ACP_FLAG 0x40000000u
#define NO_OVERRIDE 0x80000000u
struct kwin_locale {
    u16 name[6];
    u32 lcid, ansi, oem;
};
static const struct kwin_locale english_us={u"en-US",0x0409,1252,437};
struct cpinfo { u32 max; u8 fallback[2],lead[12],pad[2]; };
_Static_assert(sizeof(struct cpinfo)==20 && offsetof(struct cpinfo,lead)==6,"Win64 CPINFO");
struct entry { const char *name; u32 op,argc; };
#define KNLS_ENTRY(n,id,argc) {#n,id,argc},
static const struct entry methods[]={ KWIN_NLS_APIS(KNLS_ENTRY) };
#undef KNLS_ENTRY
static const struct entry *method(u64 op) {
    for (u32 j=0;j<ARRAY_LEN(methods);j++) if (methods[j].op==op) return methods+j;
    return NULL;
}
static bool live(const struct kwin_nls *s) {
    return s && s->owner && s->profile==&english_us;
}
bool kwin_nls_op(u64 op) { return op==KNLS_RETURN || method(op)!=NULL; }
static bool bridge(kwin_vm *vm,u32 op) {
    const u64 va=kwin_invoke_address(op);
    const u8 expected[KWIN_THUNK_LEN]={0xb8,(u8)op,(u8)(op>>8),0,0,0xcd,0x80,0xc3};
    u8 buf[KWIN_THUNK_LEN];
    return va && kwin_vm_check(vm,va,sizeof buf,KWIN_VM_R|KWIN_VM_X) &&
        !kwin_vm_check(vm,va,sizeof buf,KWIN_VM_W) && kwin_vm_read(vm,buf,va,sizeof buf) &&
        !memcmp(buf,expected,sizeof buf);
}
bool kwin_nls_enable(struct kwin_nls *s,kwin_vm *vm) {
    if (!s || s->owner || s->profile || s->approved || s->policy || s->depth ||
        !vm || kwin_vm_cr3(vm) || !bridge(vm,KNLS_RETURN)) return false;
    for (u32 j=0;j<ARRAY_LEN(methods);j++) if (!bridge(vm,methods[j].op)) return false;
    *s=(struct kwin_nls){.owner=vm,.profile=&english_us};
    return true;
}
bool kwin_nls_guard(struct kwin_nls *s,void *ctx,kwin_nls_target approved) {
    if (!live(s) || s->depth || s->approved || s->policy || !ctx || !approved ||
        !kwin_vm_cr3(s->owner) || !bridge(s->owner,KNLS_RETURN)) return false;
    s->policy=ctx;
    s->approved=approved;
    return true;
}
void kwin_nls_release(struct kwin_nls *s) { if (s) *s=(struct kwin_nls){0}; }
u64 kwin_nls_import(const struct kwin_nls *s,const char *dll,const char *name,u16 ordinal) {
    if (!live(s) || !dll || !name || ordinal || strcmp(dll,"kernel32.dll")) return 0;
    for (u32 j=0;j<ARRAY_LEN(methods);j++)
        if (!strcmp(name,methods[j].name)) return kwin_invoke_address(methods[j].op);
    return 0;
}
static bool fail(struct kwin_process *p,struct regs *r,u32 reason) {
    r->rax=0;
    return kwin_process_write_error(p,reason);
}
static bool answer(struct kwin_process *p,struct regs *r,u64 dest,i32 capacity,
                   const void *value,u32 units,bool allow_measure) {
    if (allow_measure && !capacity) { r->rax=units; return true; }
    if (capacity<(i32)units || !dest) return fail(p,r,SHORT);
    if (!kwin_vm_write(p->vm,dest,value,2u*units)) return fail(p,r,NO_ACCESS);
    r->rax=units;
    return true;
}
static u16 lower(u16 c) { return c>='A' && c<='Z' ? (u16)(c+32) : c; }
static bool same(const u16 *x,const u16 *y) {
    while (*x && lower(*x)==lower(*y)) { ++x; ++y; }
    return lower(*x)==lower(*y);
}
static u32 accept_name(const struct kwin_nls *s,u64 va) {
    if (!va) return 0; /* LOCALE_NAME_USER_DEFAULT */
    u16 name[NAME_MAX_UNITS];
    if (va<KWIN_VM_LOW || va>=KWIN_VM_END) return NO_ACCESS;
    for (u32 i=0;i<NAME_MAX_UNITS;i++) {
        if (!kwin_vm_read(s->owner,name+i,va+2u*i,2)) return NO_ACCESS;
        if (!name[i]) return same(name,s->profile->name) ||
            same(name,u"!x-sys-default-locale") ? 0 : BAD_PARAMETER;
    }
    return BAD_PARAMETER;
}
/* LCType subset kept separate from the caller's C locale. Two numeric
 * encodings matter: ILANGUAGE strings use four hexadecimal digits; other
 * I* IDs use decimal digits. LOCALE_RETURN_NUMBER always writes a DWORD. */
static bool field(const struct kwin_nls *s,struct kwin_process *p,struct regs *r,const u64 *a) {
    const u32 type=(u32)a[1], key=type&~(NO_OVERRIDE|ACP_FLAG|RETURN_NUMBER);
    const i32 cap=(i32)a[3];
    if (cap<0) return fail(p,r,BAD_PARAMETER);
    const u32 err=accept_name(s,a[0]);
    if (err) return fail(p,r,err);
    const struct kwin_locale *l=s->profile;
    const u16 *text=NULL;
    u32 number=0;
    switch (key) {
    case 0x0001: number=l->lcid&0xffffu; break; /* ILANGUAGE */
    case 0x0002: case 0x0072: text=u"English (United States)"; break;
    case 0x0003: text=u"ENU"; break;
    case 0x0005: number=1; break; /* ICOUNTRY */
    case 0x0006: case 0x1002: text=u"United States"; break;
    case 0x0007: text=u"USA"; break;
    case 0x000b: number=l->oem; break;
    case 0x000c: case 0x000f: case 0x0017: text=u","; break;
    case 0x000e: case 0x0016: text=u"."; break;
    case 0x0010: case 0x0018: text=u"3;0"; break; /* grouping */
    case 0x0011: case 0x0019: case 0x001a: number=2; break;
    case 0x0013: text=u"0123456789"; break;
    case 0x0014: text=u"$"; break;
    case 0x0015: text=u"USD"; break;
    case 0x0050: text=u""; break;
    case 0x0051: text=u"-"; break;
    case 0x0059: case 0x006d: text=u"en"; break;
    case 0x005a: text=u"US"; break;
    case 0x005c: text=l->name; break;
    case 0x006c: text=u"Latn;"; break;
    case 0x006f: case 0x1001: text=u"English"; break;
    case 0x0071: number=0; break; /* INEUTRAL */
    case 0x1004: number=l->ansi; break;
    case 0x100c: number=6; break; /* Sunday, Monday=0 */
    default: return fail(p,r,BAD_FLAGS);
    }
    if (type&RETURN_NUMBER) {
        if (text) return fail(p,r,BAD_FLAGS);
        return answer(p,r,a[2],cap,&number,2,true);
    }
    u16 buf[12]={0};
    if (!text) {
        const u32 base=key==1 ? 16u : 10u;
        u32 i=ARRAY_LEN(buf)-1;
        do {
            const u32 digit=number%base;
            buf[--i]=(u16)(digit<10?'0'+digit:'a'+digit-10);
            number/=base;
        } while (number || (key==1 && i>ARRAY_LEN(buf)-5));
        text=buf+i;
    }
    u32 n=0;
    while (text[n]) n++;
    return answer(p,r,a[2],cap,text,n+1,true);
}
static bool codepage(const struct kwin_nls *s,struct kwin_process *p,struct regs *r,const u64 *a) {
    u32 cp=(u32)a[0];
    if (cp==CP_ANSI || cp==CP_THREAD) cp=s->profile->ansi;
    if (cp==1) cp=s->profile->oem;
    if (!a[1] || (cp!=s->profile->ansi && cp!=s->profile->oem && cp!=US_ASCII && cp!=UTF8))
        return fail(p,r,BAD_PARAMETER);
    const struct cpinfo info={.max=cp==UTF8 ? 4u : 1u,.fallback={'?',0}};
    if (!kwin_vm_write(p->vm,a[1],&info,sizeof info)) return fail(p,r,NO_ACCESS);
    r->rax=1;
    return true;
}
/* ABI shared by the MSVCP wide-text operations. Never reinterpret guest
 * UTF-16 as kernel pointers. An explicit length includes embedded nulls;
 * any negative signed length also includes the terminator in type/mapping
 * operations. Nulls carry no sort weight. Each result is published with one
 * checked write after all input processing succeeds, even for in-place case
 * conversion. Windows contracts:
 * https://learn.microsoft.com/windows/win32/api/stringapiset/nf-stringapiset-getstringtypew
 * https://learn.microsoft.com/windows/win32/api/winnls/nf-winnls-lcmapstringex
 * https://learn.microsoft.com/windows/win32/api/stringapiset/nf-stringapiset-comparestringex */
enum { NO_MEMORY=8, UNSUPPORTED=50, TEXT_LIMIT=32768, TYPE1=1,
       UPPER=1, LOWER=2, DIGIT=4, SPACE=8, PUNCT=16,
       CONTROL=32, BLANK=64, HEX=128, ALPHA=256, DEFINED=512,
       MAP_LOW=0x100, MAP_UP=0x200, SORTKEY=0x400, MAP_CASING=0x1000000,
       IGNORE_CASE=1, IGNORE_MARKS=2, IGNORE_SYMBOLS=4, LANGUAGE_CASE=16,
       LANGUAGE_MARKS=32, STRING_SORT=0x1000 };
#define SORT_OPTIONS (IGNORE_CASE|IGNORE_MARKS|IGNORE_SYMBOLS|LANGUAGE_CASE|LANGUAGE_MARKS|STRING_SORT)
struct text {
    u16 *chars;
    u8 *key;
    u32 count,bytes;
};
static u32 snapshot(const kwin_vm *vm,u64 va,i32 len,struct text *out) {
    if (!va) return BAD_PARAMETER;
    if (va<KWIN_VM_LOW || va>=KWIN_VM_END) return NO_ACCESS;
    if (len>TEXT_LIMIT) return UNSUPPORTED;
    u32 n=0;
    if (len>=0) n=(u32)len;
    else {
        /* Do not require the page after the terminator to be present. */
        for (;;) {
            u16 chunk[64];
            if (n==TEXT_LIMIT) return UNSUPPORTED;
            u32 take=MIN((u32)ARRAY_LEN(chunk),TEXT_LIMIT-n);
            if (!kwin_vm_read(vm,chunk,va+2u*n,2u*take)) {
                if (!kwin_vm_read(vm,chunk,va+2u*n,2)) return NO_ACCESS;
                take=1;
            }
            u32 j=0;
            while (j<take && chunk[j]) j++;
            n+=j;
            if (j<take) { ++n; break; }
        }
    }
    if (!kwin_vm_check(vm,va,n*2u,KWIN_VM_R)) return NO_ACCESS;
    u16 *data=kmalloc_try(4u*n+2u);
    if (!data) return NO_MEMORY;
    if (!kwin_vm_read(vm,data,va,n*2u)) { kfree(data); return NO_ACCESS; }
    *out=(struct text){.chars=data,.key=(u8 *)(data+n),.count=n};
    return 0;
}
/* English one-code-unit casing and CT_CTYPE1 for basic Latin, Latin-1
 * and the remaining Windows-1252 characters. Bits are Win32 categories,
 * not libc ctype masks. No replacement or guessed Unicode fallback. */
static u32 character(u16 c,u16 *kind,u16 *lo,u16 *hi) {
    *lo=*hi=c;
    u16 bits=DEFINED;
    if (c<32 || (c>=127 && c<160)) {
        bits|=CONTROL;
        if ((c>=9 && c<=13) || c==0x85) bits|=SPACE;
        if (c==9) bits|=BLANK;
    } else if (c==' ' || c==0xa0) bits|=SPACE|BLANK;
    else if (c>='0' && c<='9') bits|=DIGIT|HEX;
    else if ((c>='A' && c<='Z') || (c>=0xc0 && c<=0xde && c!=0xd7))
        *lo=(u16)(c+32);
    else if ((c>='a' && c<='z') || (c>=0xe0 && c<=0xfe && c!=0xf7))
        *hi=(u16)(c-32);
    else if (c<127 || c==0xd7 || c==0xf7 || c==0xbf || c==0xa1) bits|=PUNCT;
    else if (c>=0xa2 && c<=0xbe) {
        bits|=PUNCT;
        if (c==0xaa || c==0xba || c==0xb5) bits|=LOWER|ALPHA;
        if (c==0xb2 || c==0xb3 || c==0xb9) bits|=DIGIT;
        if (c==0xad) bits|=CONTROL;
    } else switch (c) {
    case 0xdf: bits|=LOWER|ALPHA; break;
    case 0xff: *hi=0x178; break;
    case 0x178: *lo=0xff; break;
    case 0x152: case 0x160: case 0x17d: case 0x191: *lo=(u16)(c+1); break;
    case 0x153: case 0x161: case 0x17e: case 0x192: *hi=(u16)(c-1); break;
    case 0x2c6: bits|=ALPHA; break;
    case 0x2dc: case 0x20ac: case 0x2122: break;
    case 0x2013: case 0x2014: case 0x2018: case 0x2019: case 0x201a:
    case 0x201c: case 0x201d: case 0x201e: case 0x2020: case 0x2021:
    case 0x2022: case 0x2026: case 0x2030: case 0x2039: case 0x203a:
        bits|=PUNCT; break;
    default: return UNSUPPORTED;
    }
    if (*lo!=c) bits|=UPPER|ALPHA;
    if (*hi!=c) bits|=LOWER|ALPHA;
    if (*lo>='a' && *lo<='f') bits|=HEX;
    *kind=bits;
    return 0;
}
static u32 convert(struct text *t,u32 operation) {
    for (u32 j=0;j<t->count;j++) {
        u16 c=t->chars[j],type,lo,hi;
        u32 error=character(c,&type,&lo,&hi);
        if (error) return error;
        /* Avoid silently guessing expansion and cross-script mappings. */
        if (operation==MAP_UP && (c==0xb5 || c==0xdf)) return UNSUPPORTED;
        t->chars[j]=operation==TYPE1 ? type : operation==MAP_UP ? hi : lo;
    }
    return 0;
}
/* Only a subset of weights is installed: English letters, digits and
 * ordinary spaces, plus suppressed punctuation or marks when requested.
 * Never use binary order as a substitute for missing language data. Keys
 * are opaque, local to this profile. A primary-only prefix sorts before
 * its extension. CompareStringEx compares exactly these same keys. */
static u16 unaccent(u16 c) {
    if (c>=0xc0 && c<=0xfd && c!=0xd7 && c!=0xf7) {
        const u16 base=(u16)(c|32);
        u16 x;
        if (base<=0xe5) x='a';
        else if (base==0xe7) x='c';
        else if (base>=0xe8 && base<=0xeb) x='e';
        else if (base>=0xec && base<=0xef) x='i';
        else if (base==0xf1) x='n';
        else if (base>=0xf2 && base<=0xf6) x='o';
        else if (base>=0xf9 && base<=0xfc) x='u';
        else if (base==0xfd) x='y';
        else return c;
        return c==base ? x : (u16)(x-32);
    }
    if (c==0xff || c==0x178) return c==0xff ? 'y' : 'Y';
    if (c==0x160 || c==0x161) return c==0x160 ? 'S' : 's';
    if (c==0x17d || c==0x17e) return c==0x17d ? 'Z' : 'z';
    if ((c>=0x300 && c<=0x303) || c==0x308 || c==0x30a || c==0x30c || c==0x327)
        return 0;
    return c;
}
static u32 weights(struct text *t,u32 flags) {
    u32 size=0;
    const bool caseful=!(flags&(IGNORE_CASE|LANGUAGE_CASE));
    for (u32 i=0;i<t->count;i++) {
        u16 c=t->chars[i];
        if (flags&(IGNORE_MARKS|LANGUAGE_MARKS)) c=unaccent(c);
        if (!c) continue;
        const u16 fold=lower(c);
        if ((fold>='a' && fold<='z') || (c>='0' && c<='9')) {
            t->key[size]=(u8)fold;
        } else if (c>=32 && c<=126 && (flags&IGNORE_SYMBOLS)) continue;
        else if (c==' ') t->key[size]=' ';
        else return UNSUPPORTED;
        if (caseful) t->key[t->count+1+size]=(u8)(c==fold ? 2 : 3);
        size++;
    }
    u32 used=size;
    t->key[used++]=1;
    if (caseful) for (u32 j=0;j<size;j++) t->key[used++]=t->key[t->count+1+j];
    t->key[used++]=0;
    t->bytes=used;
    return 0;
}
static u32 text_params(const struct kwin_nls *s,const u64 *a) {
    if (a[7] || a[8]) return BAD_PARAMETER;
    if (a[6]) return UNSUPPORTED; /* no versioned weights */
    if (a[0]) {
        u16 first;
        if (!kwin_vm_read(s->owner,&first,a[0],2)) return NO_ACCESS;
        if (!first) return 0; /* invariant within our supported subset */
    }
    return accept_name(s,a[0]);
}
static bool collate(const struct kwin_nls *s,struct kwin_process *p,struct regs *r,const u64 *a) {
    const u32 flags=(u32)a[1];
    if (flags&~(u32)SORT_OPTIONS) return fail(p,r,BAD_FLAGS);
    u32 error=text_params(s,a);
    struct text x={0},y={0};
    if (!error) error=snapshot(p->vm,a[2],(i32)a[3],&x);
    if (!error) error=snapshot(p->vm,a[4],(i32)a[5],&y);
    if (!error) error=weights(&x,flags);
    if (!error) error=weights(&y,flags);
    if (!error) {
        const int cmp=memcmp(x.key,y.key,MIN(x.bytes,y.bytes));
        r->rax=cmp<0 ? 1u : cmp>0 ? 3u : 2u;
    }
    if (x.chars) kfree(x.chars);
    if (y.chars) kfree(y.chars);
    return error ? fail(p,r,error) : true;
}
static bool translate(const struct kwin_nls *s,struct kwin_process *p,struct regs *r,const u64 *a,
                      bool typing) {
    const u32 flags=typing ? (u32)a[0] : (u32)a[1];
    const u32 op=typing ? TYPE1 : flags&~(u32)MAP_CASING;
    const bool sort=!typing && (flags&SORTKEY);
    const u64 src=typing ? a[1] : a[2],dest=typing ? a[3] : a[4];
    const i32 len=typing ? (i32)a[2] : (i32)a[3],cap=typing ? 0 : (i32)a[5];
    if (!len || cap<0 || (typing && !dest)) return fail(p,r,BAD_PARAMETER);
    if (typing && flags!=TYPE1) return fail(p,r,flags==2 || flags==4 ? UNSUPPORTED : BAD_FLAGS);
    if (sort && (flags&~(u32)(SORTKEY|SORT_OPTIONS))) return fail(p,r,BAD_FLAGS);
    if (!typing && !sort && op!=MAP_LOW && op!=MAP_UP) return fail(p,r,BAD_FLAGS);
    u32 error=typing ? 0 : text_params(s,a);
    struct text t={0};
    if (!error) error=snapshot(p->vm,src,len,&t);
    if (!error) error=sort ? weights(&t,flags) : convert(&t,op);
    if (!error) {
        const u32 units=sort ? t.bytes : t.count;
        const u32 bytes=sort ? t.bytes : t.count*2;
        if (typing || cap) {
            if (!typing && (!dest || (u32)cap<units)) error=SHORT;
            else if (!kwin_vm_check(p->vm,dest,bytes,KWIN_VM_W)) error=NO_ACCESS;
            else if ((typing || sort || dest!=src) &&
                     kwin_vm_overlap(p->vm,src,t.count*2,dest,bytes)) error=BAD_PARAMETER;
            else if (!kwin_vm_write(p->vm,dest,sort ? (void *)t.key : (void *)t.chars,bytes))
                error=NO_ACCESS;
        }
        if (!error) r->rax=typing ? 1u : units;
    }
    if (t.chars) kfree(t.chars);
    return error ? fail(p,r,error) : true;
}

/* EnumSystemLocalesEx: there is exactly one installed locale. Both TRUE
 * (continue) and FALSE (stop early) from its callback finish enumeration
 * successfully. A failed gate is NOT a successful or empty enumeration.
 * https://learn.microsoft.com/windows/win32/api/winnls/nf-winnls-enumsystemlocalesex */
enum { NLS_WINDOWS=1,NLS_SUPPLEMENTAL=2,NLS_ALT=4,NLS_NEUTRAL=16,NLS_SPECIFIC=32,
       NLS_FLAGS=NLS_WINDOWS|NLS_SUPPLEMENTAL|NLS_ALT|NLS_NEUTRAL|NLS_SPECIFIC,
       NLS_INSTALLED=NLS_WINDOWS|NLS_SPECIFIC, NLS_FRAME_BYTES=224 };
_Static_assert(NLS_FRAME_BYTES%16==0 && NLS_FRAME_BYTES>=40+2*NAME_MAX_UNITS,
               "Win64 caller shadow and locale name");
static bool executable(const kwin_vm *vm,u64 va) {
    return kwin_vm_check(vm,va,1,KWIN_VM_R|KWIN_VM_X) && !kwin_vm_check(vm,va,1,KWIN_VM_W);
}
static bool allowed(const struct kwin_nls *s,u64 proc) {
    return s->approved && s->policy && proc && executable(s->owner,proc) &&
           !(proc>=KWIN_THUNK_VA && proc<KWIN_THUNK_VA+KWIN_THUNK_BYTES) &&
           s->approved(s->policy,s->owner,proc);
}
static bool enumerate(struct kwin_nls *s,struct kwin_process *p,struct regs *r,const u64 *a) {
    if (!kwin_primary_lane(p,r) || !s->approved || !s->policy) return false;
    if (!a[0] || a[3]) return fail(p,r,BAD_PARAMETER);
    const u32 flags=(u32)a[1];
    if (flags&~(u32)NLS_FLAGS) return fail(p,r,BAD_FLAGS);
    if (!allowed(s,a[0])) return false;
    if (flags && !(flags&NLS_INSTALLED)) { r->rax=1; return true; }
    if (s->depth>=KNLS_DEPTH || r->rsp<p->stack_limit+NLS_FRAME_BYTES ||
        r->rsp>p->stack_top-40 || (r->rsp&15)!=8) return false;
    const u64 sp=r->rsp-NLS_FRAME_BYTES;
    const u64 gate=kwin_invoke_address(KNLS_RETURN);
    u64 back;
    if (!kwin_vm_check(p->vm,sp,NLS_FRAME_BYTES+40,KWIN_VM_R|KWIN_VM_W) ||
        !kwin_vm_read(p->vm,&back,r->rsp,8) || !executable(p->vm,back) ||
        !kwin_vm_write(p->vm,sp,&gate,8) ||
        !kwin_vm_write(p->vm,sp+40,s->profile->name,sizeof s->profile->name)) return false;
    s->frames[s->depth++]=(struct kwin_nls_frame){p,r->rsp,back,a[0],p->layout.teb,p->tid};
    r->rsp=sp;
    r->rip=a[0];
    r->rcx=sp+40;
    r->rdx=NLS_INSTALLED;
    r->r8=a[2];
    r->r9=0;
    return true;
}
static bool complete(struct kwin_nls *s,struct kwin_process *p,struct regs *r) {
    if (!s->depth || s->depth>KNLS_DEPTH || !kwin_primary_lane(p,r) ||
        r->rip!=kwin_invoke_address(KNLS_RETURN)+7) return false;
    const struct kwin_nls_frame f=s->frames[s->depth-1];
    u64 back;
    if (f.process!=p || f.tid!=p->tid || f.teb!=p->layout.teb ||
        r->rsp!=f.rsp-NLS_FRAME_BYTES+8 || !kwin_vm_read(p->vm,&back,f.rsp,8) ||
        back!=f.caller || !executable(p->vm,back) || !allowed(s,f.proc)) return false;
    s->frames[--s->depth]=(struct kwin_nls_frame){0};
    r->rsp=f.rsp;
    r->rip=kwin_invoke_address(KNLS_EnumSystemLocalesEx)+7;
    r->rax=1;
    return true;
}
bool kwin_nls_call(struct kwin_nls *s,struct kwin_process *p,struct regs *r) {
    if (!live(s) || !p || p->vm!=s->owner || !kwin_process_ready(p) ||
        !r || (r->cs&3)!=3) return false;
    if (r->rax==KNLS_RETURN) return complete(s,p,r);
    const struct entry *e=method(r->rax);
    u64 a[12];
    if (!e || !kwin_invoke_args(p->vm,r,e->argc,a)) return false;
    switch (e->op) {
    case KNLS_GetStringTypeW: return translate(s,p,r,a,true);
    case KNLS_LCMapStringEx: return translate(s,p,r,a,false);
    case KNLS_CompareStringEx: return collate(s,p,r,a);
    case KNLS_GetUserDefaultLCID: r->rax=s->profile->lcid; return true;
    case KNLS_GetUserDefaultLangID: r->rax=s->profile->lcid&0xffffu; return true;
    case KNLS_GetUserDefaultLocaleName:
        return answer(p,r,a[0],(i32)a[1],s->profile->name,sizeof s->profile->name/2,false);
    case KNLS_EnumSystemLocalesEx: return enumerate(s,p,r,a);
    case KNLS_GetCPInfo: return codepage(s,p,r,a);
    case KNLS_GetLocaleInfoEx: return field(s,p,r,a);
    default: return false;
    }
}
