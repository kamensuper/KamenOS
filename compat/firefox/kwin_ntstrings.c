/* Counted NT string subset. All guest addresses are numbers passed through
 * kwin_vm_* only. Immutable RX thunk origin and one owner per process;
 * the only thread-local writes outside caller output are explicit SetLast.
 * https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlinitansistring
 * https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlansistringtounicodestring
 * https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlfreeunicodestring */
#include "kwin_ntstrings.h"
#include "kwin_guest_overlap.h"

#define NT_BAD_ACCESS UINT32_C(0xc0000005)
#define NT_BAD_PARAM  UINT32_C(0xc000000d)
#define NT_BAD_PARAM2 UINT32_C(0xc00000f0)
#define NT_NO_MEMORY  UINT32_C(0xc0000017)
#define NT_OVERFLOW   UINT32_C(0x80000005)
#define NT_TOO_LONG   UINT32_C(0xc0000106)
#define RW (KWIN_VM_R|KWIN_VM_W)
#define RX (KWIN_VM_R|KWIN_VM_X)
#define COMPARE_MAX (8u<<20)

struct nstr { u16 len,cap; u32 pad; u64 buffer; };
_Static_assert(sizeof(struct nstr)==16 && offsetof(struct nstr,buffer)==8,
               "64-bit ANSI_STRING and UNICODE_STRING");
static const struct { const char *name; u32 op,argc; } ops[]={
#define DEF(name,id,count) {#name,id,count},
    KWIN_NTSTR_APIS(DEF)
#undef DEF
};
static bool exact(const kwin_vm *vm,u32 id) {
    u64 va=kwin_invoke_address(id);
    const u8 expected[]={0xb8,(u8)id,(u8)(id>>8),0,0,0xcd,0x80,0xc3};
    u8 bytes[sizeof expected];
    return va && kwin_vm_check(vm,va,sizeof bytes,RX) &&
           !kwin_vm_check(vm,va,sizeof bytes,KWIN_VM_W) &&
           kwin_vm_read(vm,bytes,va,sizeof bytes) && !memcmp(bytes,expected,sizeof bytes);
}
bool kwin_ntstrings_enable(struct kwin_ntstrings *s,kwin_vm *vm) {
    if (!s || s->owner || s->count || !vm || kwin_vm_cr3(vm)) return false;
    for (int i=0;i<ARRAY_LEN(ops);i++) if (!exact(vm,ops[i].op)) return false;
    if (!kwin_vm_map(vm,KWIN_NTSTR_BASE,KWIN_NTSTR_BYTES,RW,NULL,0)) return false;
    s->owner=vm;
    return true;
}
u64 kwin_ntstrings_import(const struct kwin_ntstrings *s,const char *dll,
                           const char *name,u16 ordinal) {
    if (!s || !s->owner || !dll || !name || ordinal) return 0;
    /* The only contract pair in the five verified inputs for this group
     * is mozglue's exact RtlCompareMemory import. No contract fallback. */
    if (strcasecmp(dll,"ntdll.dll") &&
        (strcasecmp(dll,"api-ms-win-core-rtlsupport-l1-1-0.dll") ||
         strcmp(name,"RtlCompareMemory"))) return 0;
    for (int i=0;i<ARRAY_LEN(ops);i++) {
        if (!strcmp(ops[i].name,name) && exact(s->owner,ops[i].op))
            return kwin_invoke_address(ops[i].op);
    }
    return 0;
}

/* At most 128 naturally aligned, process-private buffers. No guest header
 * ever determines a free range. Freed storage is wiped before reuse. */
static bool clear(kwin_vm *vm,u64 at,u32 bytes) {
    static const u8 zeros[512];
    while (bytes) {
        u32 n=MIN(bytes,(u32)sizeof zeros);
        if (!kwin_vm_write(vm,at,zeros,n)) return false;
        at+=n; bytes-=n;
    }
    return true;
}
static u64 reserve(struct kwin_ntstrings *s,u32 bytes) {
    if (!bytes || bytes>65535 || s->count>=KWIN_NTSTR_BLOCKS) return 0;
    u32 at=0,i=0;
    for (;i<s->count;i++) {
        const struct kwin_ntstr_block *b=&s->block[i];
        if (b->at<at || !kdspan(b->at,b->bytes,KWIN_NTSTR_BYTES)) return 0;
        if (b->at-at>=bytes) break;
        at=(b->at+b->bytes+15u)&~15u;
    }
    if (!kdspan(at,bytes,KWIN_NTSTR_BYTES)) return 0;
    for (u32 j=s->count;j>i;j--) s->block[j]=s->block[j-1];
    s->block[i]=(struct kwin_ntstr_block){at,bytes};
    ++s->count;
    return KWIN_NTSTR_BASE+at;
}
static bool release(struct kwin_ntstrings *s,u64 address) {
    for (u32 i=0;i<s->count;i++) {
        if (address!=KWIN_NTSTR_BASE+s->block[i].at) continue;
        if (!clear(s->owner,address,s->block[i].bytes)) return false;
        for (u32 j=i+1;j<s->count;j++) s->block[j-1]=s->block[j];
        s->block[--s->count]=(struct kwin_ntstr_block){0};
        return true;
    }
    return false;
}
static bool owned_range(const struct kwin_ntstrings *s,u64 at,u32 bytes) {
    if (!kwin_guest_intersects(s->owner,at,bytes,KWIN_NTSTR_BASE,KWIN_NTSTR_BYTES)) return true;
    for (u32 i=0;i<s->count;i++) {
        const u64 start=KWIN_NTSTR_BASE+s->block[i].at;
        if (at>=start && at-start<=s->block[i].bytes &&
            bytes<=s->block[i].bytes-(at-start)) return true;
    }
    return false;
}
static bool output(const kwin_vm *vm,u64 at) {
    return !kwin_guest_intersects(vm,at,sizeof(struct nstr),KWIN_NTSTR_BASE,KWIN_NTSTR_BYTES) &&
           kwin_vm_check(vm,at,sizeof(struct nstr),RW);
}
static u32 source(const kwin_vm *vm,u64 at,bool wide,struct nstr *v) {
    if (!at) return NT_BAD_PARAM;
    if (!kwin_vm_read(vm,v,at,sizeof *v)) return NT_BAD_ACCESS;
    if ((wide && ((v->len|v->cap)&1u)) || v->len>v->cap ||
        (!v->buffer && v->cap)) return NT_BAD_PARAM;
    if (v->len && !kwin_vm_check(vm,v->buffer,v->len,KWIN_VM_R)) return NT_BAD_ACCESS;
    return 0;
}
static bool status(u64 *out,u32 rc) { *out=rc; return true; }

/* Copy only the descriptor, not the underlying NUL-terminated source.
 * Do not read across a page boundary following a valid final terminator. */
static bool init(kwin_vm *vm,u64 dest,u64 src,bool wide) {
    if (!output(vm,dest)) return false;
    struct nstr v={0};
    if (src) {
        const u32 unit=wide?2u:1u,bound=wide?65532u:65534u;
        u32 used=0;
        while (used<bound) {
            u8 buf[256];
            u64 at=src+used;
            u32 page=(u32)(KWIN_VM_PAGE_SIZE-(at&(KWIN_VM_PAGE_SIZE-1u)));
            u32 n=MIN(bound-used,MIN(page,(u32)sizeof buf));
            if (wide) n=n==1?2:n&~1u;
            if (!kwin_vm_read(vm,buf,at,n)) return false;
            u32 j=0;
            while (j<n && (wide?kd16(buf+j):buf[j])) j+=unit;
            used+=j;
            if (j<n) break;
        }
        if (kwin_guest_intersects(vm,src,used+unit,dest,sizeof v)) return false;
        v=(struct nstr){(u16)used,(u16)(used+unit),0,src};
    }
    return kwin_vm_write(vm,dest,&v,sizeof v);
}

/* This restricted single-code-unit uppercase profile is intentionally not
 * a case-folding search. Unsupported unequal units in insensitive mode
 * stop the call rather than returning an invented ordering. */
static bool upper(u16 in,u16 *out) {
    u16 c=in;
    if ((c>='a' && c<='z') || (c>=0xe0 && c<=0xf6) || (c>=0xf8 && c<=0xfe) ||
        (c>=0x430 && c<=0x44f)) c=(u16)(c-32);
    else if (c>=0x450 && c<=0x45f) c=(u16)(c-80);
    else if (c==0xff) c=0x178;
    else if (c==0x153 || c==0x161 || c==0x17e) c--;
    else if (!(c<=0xff || c==0x152 || c==0x160 || c==0x178 || c==0x17d ||
               (c>=0x400 && c<=0x42f) || (c>=0xd800 && c<=0xdfff))) return false;
    *out=c;
    return true;
}
static bool compare(const kwin_vm *vm,const u64 *a,bool equal,u64 *out) {
    struct nstr left,right;
    if (source(vm,a[0],true,&left) || source(vm,a[1],true,&right)) return false;
    if (equal && left.len!=right.len) return status(out,0);
    const u32 bytes=MIN(left.len,right.len);
    i32 result=(i32)left.len-(i32)right.len;
    for (u32 pos=0;pos<bytes;) {
        u16 x[128],y[128];
        u32 n=MIN(bytes-pos,(u32)sizeof x);
        if (!kwin_vm_read(vm,x,left.buffer+pos,n) ||
            !kwin_vm_read(vm,y,right.buffer+pos,n)) return false;
        for (u32 i=0;i<n/2;i++) {
            if (x[i]==y[i]) continue;
            if ((u8)a[2] && (!upper(x[i],&x[i]) || !upper(y[i],&y[i]))) return false;
            if (x[i]!=y[i]) {
                result=(i32)x[i]-(i32)y[i];
                return status(out,equal?0:(u32)result);
            }
        }
        pos+=n;
    }
    return status(out,equal?(u32)(result==0):(u32)result);
}
static bool memory(const kwin_vm *vm,const u64 *a,u64 *out,bool prefix) {
    u64 bytes=a[2];
    if (bytes>COMPARE_MAX) return false;
    if (bytes && (!kwin_vm_check(vm,a[0],bytes,KWIN_VM_R) ||
                  !kwin_vm_check(vm,a[1],bytes,KWIN_VM_R))) return false;
    for (u64 pos=0;pos<bytes;) {
        u8 x[512],y[512];
        u64 n=MIN(bytes-pos,sizeof x);
        if (!kwin_vm_read(vm,x,a[0]+pos,n) || !kwin_vm_read(vm,y,a[1]+pos,n))
            return false;
        for (u64 j=0;j<n;j++)
            if (x[j]!=y[j]) {
                *out=prefix ? pos+j : (u32)((i32)x[j]-(i32)y[j]);
                return true;
            }
        pos+=n;
    }
    *out=prefix ? bytes : 0;
    return true;
}
/* Direct NTDLL memory routines only. Never intercept the packaged MSVC
 * export addresses, whose load-config dispatch must be honored. Preflight
 * the complete operation so a bad trailing page cannot cause partial writes.
 * Caller serializes VM mutation; the local slice is never a user pointer. */
static bool change(struct kwin_ntstrings *s,u32 op,const u64 *a,u64 *out) {
    kwin_vm *vm=s->owner;
    const u64 dst=a[0],src=a[1],bytes=a[2];
    const bool fill=op==KNTSTR_memset;
    if (bytes>COMPARE_MAX || (bytes && !kwin_vm_check(vm,dst,bytes,KWIN_VM_W)) ||
        (bytes && !fill && !kwin_vm_check(vm,src,bytes,KWIN_VM_R))) return false;
    bool overlap=!fill && kwin_guest_intersects(vm,dst,bytes,src,bytes);
    if (overlap && op==KNTSTR_memcpy && src!=dst) return false;
    if (!fill && dst==src) { *out=dst; return true; }
#ifdef KWIN_VM_SEC_BASE
    /* Virtual ordering cannot select a safe copy direction if two section
     * views share backing. Snapshot the entire range before the first
     * destination write; no allocation or release in the trap handler. */
    if (overlap && kdintersects(src,bytes,KWIN_VM_SEC_BASE,KWIN_VM_SEC_END-KWIN_VM_SEC_BASE) &&
        kdintersects(dst,bytes,KWIN_VM_SEC_BASE,KWIN_VM_SEC_END-KWIN_VM_SEC_BASE)) {
        if (bytes>sizeof s->move_snapshot) return false;
        bool ok=kwin_vm_read(vm,s->move_snapshot,src,bytes) &&
                kwin_vm_write(vm,dst,s->move_snapshot,bytes);
        memset(s->move_snapshot,0,bytes);
        if (!ok) return false;
        *out=dst;
        return true;
    }
#endif
    u8 chunk[512];
    if (fill) memset(chunk,(u8)src,sizeof chunk);
    for (u64 done=0;done<bytes;) {
        const u64 n=MIN(bytes-done,sizeof chunk);
        const u64 off=overlap && dst>src?bytes-done-n:done;
        if ((!fill && !kwin_vm_read(vm,chunk,src+off,n)) ||
            !kwin_vm_write(vm,dst+off,chunk,n)) return false;
        done+=n;
    }
    *out=dst;
    return true;
}
static bool duplicate(struct kwin_ntstrings *s,const u64 *a,u64 *out) {
    kwin_vm *vm=s->owner;
    u32 flags=(u32)a[0];
    struct nstr src,dst={0};
    if ((flags!=0 && flags!=1 && flags!=3) || !a[2] ||
        kwin_guest_intersects(vm,a[1],sizeof src,a[2],sizeof dst)) return status(out,NT_BAD_PARAM);
    u32 rc=source(vm,a[1],true,&src);
    if (rc) return status(out,rc);
    if (!output(vm,a[2])) return status(out,NT_BAD_ACCESS);
    if (!owned_range(s,a[1],sizeof src) || !owned_range(s,src.buffer,src.len) ||
        kwin_guest_intersects(vm,src.buffer,src.len,a[2],sizeof dst)) return status(out,NT_BAD_PARAM);
    if (!src.len && flags!=3) return kwin_vm_write(vm,a[2],&dst,sizeof dst);
    u32 n=src.len+(flags?2u:0u);
    if (n>65534) return status(out,NT_TOO_LONG);
    u64 address=reserve(s,n);
    if (!address) return status(out,NT_NO_MEMORY);
    if (kwin_guest_intersects(vm,address,n,src.buffer,src.len) ||
        kwin_guest_intersects(vm,address,n,a[1],sizeof src)) {
        if (!release(s,address)) return false;
        return status(out,NT_BAD_PARAM);
    }
    dst=(struct nstr){src.len,(u16)n,0,address};
    for (u32 pos=0;pos<src.len;) {
        u8 chunk[512];
        u32 take=MIN(src.len-pos,(u32)sizeof chunk);
        if (!kwin_vm_read(vm,chunk,src.buffer+pos,take) ||
            !kwin_vm_write(vm,address+pos,chunk,take)) goto stop;
        pos+=take;
    }
    if (flags && !clear(vm,address+src.len,2)) goto stop;
    if (kwin_vm_write(vm,a[2],&dst,sizeof dst)) return true;
stop:
    (void)release(s,address);
    return false;
}
static bool free_string(struct kwin_ntstrings *s,u64 desc) {
    struct nstr v,empty={0};
    if (!output(s->owner,desc) || !kwin_vm_read(s->owner,&v,desc,sizeof v)) return false;
    if (v.buffer && !release(s,v.buffer)) return false;
    return kwin_vm_write(s->owner,desc,&empty,sizeof empty);
}

/* Explicit en-US process ANSI code page (1252), not host locale or UTF-8.
 * Undefined C1 byte positions round-trip as control code points. */
static u16 cp1252(u8 c) {
    static const u16 map[]={
        0x20ac,0x0081,0x201a,0x0192,0x201e,0x2026,0x2020,0x2021,
        0x02c6,0x2030,0x0160,0x2039,0x0152,0x008d,0x017d,0x008f,
        0x0090,0x2018,0x2019,0x201c,0x201d,0x2022,0x2013,0x2014,
        0x02dc,0x2122,0x0161,0x203a,0x0153,0x009d,0x017e,0x0178
    };
    return c>=0x80 && c<=0x9f?map[c-0x80]:(u16)c;
}
static bool convert(struct kwin_ntstrings *s,const u64 *a,u64 *out) {
    kwin_vm *vm=s->owner;
    struct nstr src,dst={0};
    bool allocate=(u8)a[2]!=0;
    if (!a[0] || kwin_guest_intersects(vm,a[0],sizeof dst,a[1],sizeof src)) return status(out,NT_BAD_PARAM);
    u32 rc=source(vm,a[1],false,&src);
    if (rc) return status(out,rc);
    if (!output(vm,a[0])) return status(out,NT_BAD_ACCESS);
    u32 n=2u*(src.len+1u);
    if (n>65534) return status(out,NT_BAD_PARAM2);
    if (!owned_range(s,a[1],sizeof src) || !owned_range(s,src.buffer,src.len) ||
        kwin_guest_intersects(vm,src.buffer,src.len,a[0],sizeof dst)) return status(out,NT_BAD_PARAM);
    if (allocate) {
        dst.cap=(u16)n;
        dst.buffer=reserve(s,n);
        if (!dst.buffer) return status(out,NT_NO_MEMORY);
    } else {
        if (!kwin_vm_read(vm,&dst,a[0],sizeof dst)) return false;
        if (dst.cap<n) {
            const u16 needed=(u16)(n-2);
            if (!kwin_vm_write(vm,a[0],&needed,2)) return false;
            return status(out,NT_OVERFLOW);
        }
        if (!kwin_vm_check(vm,dst.buffer,n,KWIN_VM_W) || !owned_range(s,dst.buffer,n))
            return status(out,NT_BAD_ACCESS);
    }
    if (kwin_guest_intersects(vm,dst.buffer,n,src.buffer,src.len) ||
        kwin_guest_intersects(vm,dst.buffer,n,a[1],sizeof src) ||
        kwin_guest_intersects(vm,dst.buffer,n,a[0],sizeof dst)) {
        if (allocate && !release(s,dst.buffer)) return false;
        return status(out,NT_BAD_PARAM);
    }
    dst.len=(u16)(n-2);
    for (u32 pos=0;pos<src.len;) {
        u8 from[128]; u16 to[128];
        u32 take=MIN(src.len-pos,(u32)sizeof from);
        if (!kwin_vm_read(vm,from,src.buffer+pos,take)) goto stop;
        for (u32 i=0;i<take;i++) to[i]=cp1252(from[i]);
        if (!kwin_vm_write(vm,dst.buffer+2u*pos,to,2u*take)) goto stop;
        pos+=take;
    }
    if (clear(vm,dst.buffer+dst.len,2) && kwin_vm_write(vm,a[0],&dst,sizeof dst)) return true;
stop:
    if (allocate) (void)release(s,dst.buffer);
    return false;
}
bool kwin_ntstrings_call(struct kwin_ntstrings *s,struct kwin_process *p,struct regs *r) {
    if (!s || !p || !p->vm || s->owner!=p->vm || s->count>KWIN_NTSTR_BLOCKS ||
        !kwin_process_ready(p) || !r || (r->cs&3)!=3) return false;
    u32 op=(u32)r->rax;
    int j=0;
    while (j<ARRAY_LEN(ops) && ops[j].op!=r->rax) ++j;
    u64 a[12];
    if (j==ARRAY_LEN(ops) || !exact(p->vm,op) ||
        !kwin_invoke_args(p->vm,r,ops[j].argc,a)) return false;
    r->rax=0;
    switch (op) {
    case KNTSTR_RtlInitAnsiString:
    case KNTSTR_RtlInitUnicodeString:
        return init(p->vm,a[0],a[1],op==KNTSTR_RtlInitUnicodeString);
    case KNTSTR_RtlCompareUnicodeString:
    case KNTSTR_RtlEqualUnicodeString:
        return compare(p->vm,a,op==KNTSTR_RtlEqualUnicodeString,&r->rax);
    case KNTSTR_RtlDuplicateUnicodeString: return duplicate(s,a,&r->rax);
    case KNTSTR_RtlFreeUnicodeString: return free_string(s,a[0]);
    case KNTSTR_RtlAnsiStringToUnicodeString: return convert(s,a,&r->rax);
    case KNTSTR_RtlCompareMemory:
    case KNTSTR_memcmp: return memory(p->vm,a,&r->rax,op==KNTSTR_RtlCompareMemory);
    case KNTSTR_memcpy:
    case KNTSTR_memmove:
    case KNTSTR_memset: return change(s,op,a,&r->rax);
    case KNTSTR_RtlGetLastWin32Error: {
        u32 err;
        if (!kwin_process_read_error(p,&err)) return false;
        r->rax=err;
        return true;
    }
    case KNTSTR_RtlSetLastWin32Error: return kwin_process_write_error(p,(u32)a[0]);
    default: return false;
    }
}
