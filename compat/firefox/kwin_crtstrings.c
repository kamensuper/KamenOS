/* C-locale Win64 services for the five authenticated launch images.
 * No general UCRT forwarding, PE execution, or host pointers. Every input
 * address is validated and copied through the authoritative VM functions.
 * See CRT-STRINGS.md for supported/error modes and source references. */
#include "kwin_crtstrings.h"
#include "kwin_guest_overlap.h"

#define RW (KWIN_VM_R|KWIN_VM_W)
#define RX (KWIN_VM_R|KWIN_VM_X)
#define CRT_NOMEM 12
#define CRT_TRUNCATED 80
#define S_MAX KWIN_CRT_SCAN_BYTES
#define CRT_PROVIDER_STRING  "api-ms-win-crt-string-l1-1-0.dll"
#define CRT_PROVIDER_RUNTIME "api-ms-win-crt-runtime-l1-1-0.dll"
#define CRT_PROVIDER_HEAP    "api-ms-win-crt-heap-l1-1-0.dll"
#define CRT_PROVIDER_NTDLL   "ntdll.dll"
struct entry { const char *name,*dll; u32 op,argc; };
static const struct entry ops[]={
#define DEF(name,id,count,lib) {#name,CRT_PROVIDER_##lib,id,count},
    KWIN_CRTSTR_APIS(DEF)
#undef DEF
};
#define HEAP_ID(name,id) H_##name=id,
enum heap_op { KWIN_MEMORY_APIS(HEAP_ID) };
#undef HEAP_ID

static const struct entry *entry_for(u64 op) {
    for (u32 j=0;j<ARRAY_LEN(ops);j++)
        if (ops[j].op==op) return &ops[j];
    return NULL;
}
bool kwin_crtstrings_op(u64 op) { return entry_for(op)!=NULL; }
static bool exact(const kwin_vm *vm,u32 id) {
    const u64 va=kwin_invoke_address(id);
    const u8 expected[]={0xb8,(u8)id,(u8)(id>>8),0,0,0xcd,0x80,0xc3};
    u8 bytes[sizeof expected];
    return va && kwin_vm_check(vm,va,sizeof bytes,RX) &&
           !kwin_vm_check(vm,va,sizeof bytes,KWIN_VM_W) &&
           kwin_vm_read(vm,bytes,va,sizeof bytes) && !memcmp(bytes,expected,sizeof bytes);
}
bool kwin_crtstrings_enable(struct kwin_crtstrings *s,kwin_vm *vm) {
    if (!s || s->owner || !vm || kwin_vm_cr3(vm)) return false;
    for (u32 j=0;j<ARRAY_LEN(ops);j++) if (!exact(vm,ops[j].op)) return false;
    if (!kwin_vm_map(vm,KWIN_CRT_ERRNO_BASE,KWIN_VM_PAGE_SIZE,RW,NULL,0)) return false;
    memset(s,0,sizeof *s);
    s->owner=vm;
    s->initial_locale=true;
    return true;
}
u64 kwin_crtstrings_import(const struct kwin_crtstrings *s,const char *dll,
                            const char *name,u16 ordinal) {
    if (!s || !s->owner || !s->initial_locale || !dll || !name || ordinal) return 0;
    for (u32 j=0;j<ARRAY_LEN(ops);j++) {
        const struct entry *e=&ops[j];
        if (!strcmp(e->name,name) && !strcasecmp(e->dll,dll) && exact(s->owner,e->op))
            return kwin_invoke_address(e->op);
    }
    return 0;
}

/* errno is a mutable CRT int in the calling guest's memory, not LastError.
 * Only the trusted scheduler selects a TEB and thread ID. No value stored
 * in that guest page can affect who owns a slot. */
static bool cell(struct kwin_crtstrings *s,const struct kwin_process *p,
                 bool drop,u64 *address) {
    if (!s || !s->owner || !p || s->owner!=p->vm || !kwin_process_ready(p)) return false;
    const u64 teb=p->active?p->active->teb:p->layout.teb;
    const u32 tid=p->active?p->active->tid:p->tid;
    if (!tid || !kwin_vm_check(p->vm,teb,0x6c,RW)) return false;
    u32 slot=KWIN_CRT_THREADS;
    for (u32 j=0;j<KWIN_CRT_THREADS;j++) {
        const struct kwin_crt_thread *t=&s->thread[j];
        if (!t->tid) {
            if (slot==KWIN_CRT_THREADS) slot=j;
        } else if (t->teb==teb || t->tid==tid) {
            if (t->teb!=teb || t->tid!=tid) return false;
            slot=j;
            if (!drop) {
                *address=KWIN_CRT_ERRNO_BASE+4u*slot;
                return true;
            }
            break;
        }
    }
    if (drop && (slot==KWIN_CRT_THREADS || !s->thread[slot].tid)) return true;
    if (slot==KWIN_CRT_THREADS) return false;
    const i32 zero=0;
    *address=KWIN_CRT_ERRNO_BASE+4u*slot;
    if (!kwin_vm_write(p->vm,*address,&zero,sizeof zero)) return false;
    s->thread[slot]=drop?(struct kwin_crt_thread){0}:(struct kwin_crt_thread){teb,tid};
    return true;
}
bool kwin_crtstrings_error(struct kwin_crtstrings *s,const struct kwin_process *p,i32 value) {
    u64 address;
    return cell(s,p,false,&address) && kwin_vm_write(p->vm,address,&value,sizeof value);
}
bool kwin_crtstrings_drop_thread(struct kwin_crtstrings *s,const struct kwin_process *p) {
    u64 address;
    return cell(s,p,true,&address);
}

/* Delegate to the same process-owned heap as GetProcessHeap/HeapAlloc.
 * The service frame has already been checked. The Win32 backend is never
 * permitted to set LastError on a CRT or native NT path. */
static bool heap(struct kwin_memory *m,u32 op,u64 token,u32 flags,
                 u64 arg,u64 size,u64 *value) {
    struct regs h={.rax=op,.rcx=token,.rdx=flags,.r8=arg,.r9=size};
    if (!kwin_memory_call(m,&h)) return false;
    *value=h.rax;
    return true;
}
static bool allocated(struct kwin_memory *m,u64 token,u64 block) {
    u64 value;
    return block && heap(m,H_HeapSize,token,0,block,0,&value) && value!=UINT64_MAX;
}
static bool native_heap(struct kwin_memory *m,u32 op,const u64 *a,u64 *out) {
    const u32 flags=(u32)a[1];
    if (op==KCRT_RtlFreeHeap) {
        if (flags&~1u) return false;
        if (!allocated(m,a[0],a[2])) { *out=0; return true; }
        return heap(m,H_HeapFree,a[0],flags,a[2],0,out);
    }
    const bool resize=op==KCRT_RtlReAllocateHeap;
    if (flags&~(resize?0x19u:9u)) return false; /* no exception emulation */
    return heap(m,resize?H_HeapReAlloc:H_HeapAlloc,a[0],flags,a[2],a[3],out);
}
/* Direct calls use the no-handler profile. The Firefox namespace routes
 * _callnewh and recoverable OOM through its guarded policy provider. */
static bool no_new_handler(const struct kwin_crtstrings *s,u64 *out) {
    if (s->new_mode>1) return false;
    *out=0;
    return true;
}
static bool oom(struct kwin_crtstrings *s,const struct kwin_process *p,u64 *out) {
    *out=0;
    if (s->new_mode && !no_new_handler(s,out)) return false;
    return kwin_crtstrings_error(s,p,CRT_NOMEM);
}
static bool crt_heap(struct kwin_crtstrings *s,const struct kwin_process *p,
                     struct kwin_memory *m,u32 op,const u64 *a,u64 *out,u64 *retry) {
    *out=0;
    if (op==KCRT__set_new_mode) {
        if ((u32)a[0]>1) return false; /* invalid-parameter handler unsupported */
        *out=s->new_mode;
        s->new_mode=(u32)a[0];
        return true;
    }
    if (op==KCRT__callnewh) return no_new_handler(s,out);
    const bool resize=op==KCRT_realloc && a[0];
    const bool clear=op==KCRT_calloc;
    u64 token;
    if (!heap(m,H_GetProcessHeap,0,0,0,0,&token) || !token) return false;
    if (op==KCRT_free && !a[0]) return true;
    if ((resize || op==KCRT_free) && !allocated(m,token,a[0])) return false;
    if (op==KCRT_free || (resize && !a[1])) {
        u64 ok;
        return heap(m,H_HeapFree,token,0,a[0],0,&ok) && ok;
    }
    if (clear && a[1] && a[0]>UINT64_MAX/a[1]) return oom(s,p,out);
    u64 size=clear?a[0]*a[1]:op==KCRT_realloc?a[1]:a[0];
    if (!size) size=1;
    if (!heap(m,resize?H_HeapReAlloc:H_HeapAlloc,token,clear?8u:0u,
              resize?a[0]:size,resize?size:0,out)) return false;
    if (*out) return true;
    if (retry && s->new_mode==1 && size<=UINT64_MAX-31u) {
        *retry=size; return true;
    }
    return oom(s,p,out);
}

/* C locale, byte strings and 16-bit guest wchar_t. Do not rely on the
 * host locale, sizeof(wchar_t), alignment, or libc's vectorized overreads.
 * A short read stops at the current page; a split WCHAR is checked as an
 * individual two-byte read. A successful NUL never requires another page. */
struct reader {
    const kwin_vm *vm;
    u64 address;
    u32 unit,used,pos,bytes;
    u8 cache[256];
};
static bool next(struct reader *q,u16 *v) {
    if (q->pos==q->bytes) {
        if (q->used>=S_MAX) return false;
        const u64 at=q->address+q->used;
        u32 page=(u32)(KWIN_VM_PAGE_SIZE-(at&(KWIN_VM_PAGE_SIZE-1u)));
        u32 n=MIN(page,MIN(S_MAX-q->used,(u32)sizeof q->cache));
        if (q->unit==2) n=n==1?2:n&~1u;
        if (!kwin_vm_read(q->vm,q->cache,at,n)) return false;
        q->bytes=n;
        q->pos=0;
    }
    const u8 *ptr=&q->cache[q->pos];
    *v=q->unit==1?ptr[0]:kd16(ptr);
    q->used+=q->unit;
    q->pos+=q->unit;
    return true;
}
/* Returns an untampered count of nonzero code units up to limit. Limit
 * UINT64_MAX requests a terminator. Exceeding S_MAX is never truncation. */
static bool scan(const kwin_vm *vm,u64 at,u32 unit,u64 limit,u32 *length) {
    struct reader q={.vm=vm,.address=at,.unit=unit};
    u32 count=0;
    while (count<limit) {
        u16 c;
        if (!next(&q,&c)) return false;
        if (!c) break;
        ++count;
    }
    *length=count;
    return true;
}
static u16 lower(u16 c) { return (u16)(c>='A' && c<='Z'?c+32:c); }
static u16 upper(u16 c) { return (u16)(c>='a' && c<='z'?c-32:c); }
static bool classify(u32 op,u64 in,u64 *out) {
    if (op==KCRT_towlower) { *out=lower((u16)in); return true; }
    const i32 c=(i32)(u32)in;
    if (c< -1 || c>255) return false;
    switch (op) {
    case KCRT_tolower: *out=c<0?UINT32_MAX:lower((u16)c); break;
    case KCRT_islower: *out=c>='a' && c<='z'?2u:0; break;
    case KCRT_isupper: *out=c>='A' && c<='Z'?1u:0; break;
    case KCRT_isspace: *out=c==' ' || (c>=9 && c<=13)?8u:0; break;
    case KCRT_isxdigit:
        *out=(c>='0' && c<='9') || (c>='a' && c<='f') ||
             (c>='A' && c<='F') ? 128u:0;
        break;
    default: return false;
    }
    return true;
}
static bool compare(const kwin_vm *vm,u32 op,const u64 *a,u64 *out) {
    const bool insensitive=op==KCRT__stricmp || op==KCRT__wcsnicmp;
    const bool counted=op==KCRT_strncmp || op==KCRT_wcsncmp || op==KCRT__wcsnicmp;
    const u32 unit=op==KCRT_wcscmp || op==KCRT_wcsncmp || op==KCRT__wcsnicmp?2u:1u;
    struct reader lhs={.vm=vm,.address=a[0],.unit=unit};
    struct reader rhs={.vm=vm,.address=a[1],.unit=unit};
    *out=0;
    for (u64 i=0;!counted || i<a[2];i++) {
        u16 x,y;
        if (!next(&lhs,&x) || !next(&rhs,&y)) return false;
        if (insensitive) { x=lower(x); y=lower(y); }
        if (x!=y || !x) {
            *out=(u32)((i32)x-(i32)y);
            return true;
        }
    }
    return true;
}
/* Copy meaningful units then pad with zero. Validate the entire target
 * before writing. Only the exact source span plus any observed terminator
 * participates in alias rejection. */
static bool emit(kwin_vm *vm,u64 dst,u64 src,u32 content,u32 read,u32 write) {
    if (!write) return true;
    if (content>write || content>read || write>S_MAX ||
        kwin_guest_intersects(vm,dst,write,src,read) ||
        !kwin_vm_check(vm,dst,write,KWIN_VM_W) ||
        (read && !kwin_vm_check(vm,src,read,KWIN_VM_R))) return false;
    u8 block[256];
    for (u32 done=0;done<write;) {
        const u32 n=MIN(write-done,(u32)sizeof block);
        const u32 partial=content>done?MIN(content-done,n):0;
        if (partial && !kwin_vm_read(vm,block,src+done,partial)) return false;
        if (partial<n) memset(block+partial,0,n-partial);
        if (!kwin_vm_write(vm,dst+done,block,n)) return false;
        done+=n;
    }
    return true;
}
static bool copy(kwin_vm *vm,u32 op,const u64 *a,u64 *out) {
    const u32 unit=op==KCRT_strcpy || op==KCRT_strncpy?1u:2u;
    const bool counted=op==KCRT_strncpy || op==KCRT_wcsncpy;
    if (counted && a[2]>S_MAX/unit) return false;
    const u64 limit=counted?a[2]:UINT64_MAX;
    u32 n;
    if (!scan(vm,a[1],unit,limit,&n)) return false;
    const u32 read=(n+(u32)(n<limit))*unit;
    const u32 written=counted?(u32)limit*unit:read;
    *out=a[0];
    return emit(vm,a[0],a[1],n*unit,read,written);
}
/* Valid secure copies and explicit _TRUNCATE. Unsupported invalid-
 * parameter callbacks are a stop, never an invented success or resume. */
static bool secure(kwin_vm *vm,u32 op,const u64 *a,u64 *out) {
    const u32 unit=op==KCRT_strcpy_s?1u:2u;
    const bool counted=op==KCRT_wcsncpy_s;
    const bool append=op==KCRT_wcscat_s;
    const bool truncate=counted && a[3]==UINT64_MAX;
    *out=0;
    if (counted && !a[0] && !a[1] && !a[3]) return true;
    if (!a[0] || !a[1] || a[1]>S_MAX/unit ||
        !kwin_vm_check(vm,a[0],a[1]*unit,KWIN_VM_W)) return false;
    const u32 cap=(u32)a[1];
    u32 prior=0;
    if (append && (!scan(vm,a[0],unit,cap,&prior) || prior==cap)) return false;
    const u32 available=cap-prior;
    const u32 limit=counted && a[3]<available?(u32)a[3]:available;
    u32 n;
    if (!scan(vm,a[2],unit,limit,&n)) return false;
    const u32 read=(n+(u32)(n<limit))*unit;
    if (n==available) {
        if (!truncate) return false;
        --n;
        *out=CRT_TRUNCATED;
    }
    if (kwin_guest_intersects(vm,a[0],(prior+n+1u)*unit,a[2],read)) return false;
    return emit(vm,a[0]+prior*unit,a[2],n*unit,read,(n+1u)*unit);
}
static bool uppercase(kwin_vm *vm,const u64 *a,u64 *out) {
    u32 n;
    if (!a[1] || a[1]>S_MAX/2u || !scan(vm,a[0],2,a[1],&n) ||
        n>=a[1] || !kwin_vm_check(vm,a[0],(n+1u)*2u,KWIN_VM_W)) return false;
    for (u32 pos=0;pos<n;) {
        u16 block[128];
        const u32 len=MIN(n-pos,(u32)ARRAY_LEN(block));
        const u64 at=a[0]+2u*pos;
        if (!kwin_vm_read(vm,block,at,2u*len)) return false;
        for (u32 j=0;j<len;j++) block[j]=upper(block[j]);
        if (!kwin_vm_write(vm,at,block,2u*len)) return false;
        pos+=len;
    }
    *out=0;
    return true;
}
static bool duplicate(struct kwin_crtstrings *s,const struct kwin_process *p,
                      struct kwin_memory *m,u64 src,u64 *out,u64 *retry) {
    u32 n;
    if (!scan(p->vm,src,2,UINT64_MAX,&n)) return false;
    const u32 total=(n+1u)*2u;
    const u64 args[2]={total,0};
    if (!crt_heap(s,p,m,KCRT_malloc,args,out,retry)) return false;
    if (!*out) return true;
    if (emit(p->vm,*out,src,n*2u,total,total)) return true;
    const u64 cleanup[2]={*out,0};
    (void)crt_heap(s,p,m,KCRT_free,cleanup,out,NULL);
    return false;
}

static bool find_any(struct kwin_crtstrings *s,u32 op,const u64 *a,u64 *out) {
    kwin_vm *vm=s->owner;
    const bool tokenize=op==KCRT_wcstok_s;
    const u32 unit=op==KCRT_strcspn?1u:2u;
    u64 source=a[0];
    if (tokenize) {
        if (!kwin_vm_check(vm,a[2],8,RW)) return false;
        if (!source && !kwin_vm_read(vm,&source,a[2],8)) return false;
    }
    memset(s->delimiters,0,sizeof s->delimiters);
    struct reader set={.vm=vm,.address=a[1],.unit=unit};
    for (;;) {
        u16 c;
        if (!next(&set,&c)) return false;
        if (!c) break;
        s->delimiters[c>>6]|=UINT64_C(1)<<(c&63);
    }
    struct reader input={.vm=vm,.address=source,.unit=unit};
    u64 begin=0;
    for (;;) {
        u16 c;
        if (!next(&input,&c)) return false;
        const u64 here=source+input.used-unit;
        const bool hit=!!(s->delimiters[c>>6]&(UINT64_C(1)<<(c&63)));
        if (!tokenize) {
            if (c && !hit) continue;
            *out=op==KCRT_strcspn?here-source:(c?here:0);
            return true;
        }
        if (!begin && c && hit) continue;
        if (c && !hit) {
            if (!begin) begin=here;
            continue;
        }
        if (kwin_guest_intersects(vm,a[2],8,source,input.used) ||
            kwin_guest_intersects(vm,a[2],8,a[1],set.used) ||
            (hit && kwin_guest_intersects(vm,here,2,a[1],set.used))) return false;
        const u64 following=here+(hit?2u:0);
        const u16 zero=0;
        if (hit && !kwin_vm_write(vm,here,&zero,2)) return false;
        if (!kwin_vm_write(vm,a[2],&following,8)) return false;
        *out=begin;
        return true;
    }
}
bool kwin_crtstrings_call(struct kwin_crtstrings *s,struct kwin_process *p,
                          struct kwin_memory *m,struct regs *r) {
    return kwin_crtstrings_attempt(s,p,m,r,NULL);
}
bool kwin_crtstrings_attempt(struct kwin_crtstrings *s,struct kwin_process *p,
                             struct kwin_memory *m,struct regs *r,u64 *retry) {
    if (retry) *retry=0;
    if (!s || !p || !s->owner || s->owner!=p->vm || !s->initial_locale ||
        !kwin_process_ready(p) || !kwin_memory_owned_by(m,p) ||
        !r || (r->cs&3)!=3) return false;
    const struct entry *e=entry_for(r->rax);
    u64 a[12];
    if (!e || !exact(p->vm,e->op) || !kwin_invoke_args(p->vm,r,e->argc,a)) return false;
    const u32 op=e->op;
    u64 *out=&r->rax;
    *out=0;
    switch (op) {
    case KCRT__errno: return cell(s,p,false,out);
    case KCRT__set_new_mode: case KCRT__callnewh: case KCRT_malloc:
    case KCRT_calloc: case KCRT_realloc: case KCRT_free:
        return crt_heap(s,p,m,op,a,out,retry);
    case KCRT_RtlAllocateHeap: case KCRT_RtlReAllocateHeap: case KCRT_RtlFreeHeap:
        return native_heap(m,op,a,out);
    case KCRT_isupper: case KCRT_islower: case KCRT_isspace:
    case KCRT_isxdigit: case KCRT_tolower: case KCRT_towlower:
        return classify(op,a[0],out);
    case KCRT_strcmp: case KCRT_strncmp: case KCRT_wcscmp: case KCRT_wcsncmp:
    case KCRT__stricmp: case KCRT__wcsnicmp:
        return compare(p->vm,op,a,out);
    case KCRT_strlen: case KCRT_strnlen: case KCRT___strncnt:
    case KCRT_wcslen: case KCRT_wcsnlen: {
        u32 n;
        const u32 unit=op==KCRT_wcslen || op==KCRT_wcsnlen?2u:1u;
        const u64 limit=op==KCRT_strlen || op==KCRT_wcslen?UINT64_MAX:a[1];
        if (!scan(p->vm,a[0],unit,limit,&n)) return false;
        *out=n;
        return true;
    }
    case KCRT_strcpy: case KCRT_strncpy: case KCRT_wcscpy: case KCRT_wcsncpy:
        return copy(p->vm,op,a,out);
    case KCRT_strcpy_s: case KCRT_wcscpy_s: case KCRT_wcscat_s: case KCRT_wcsncpy_s:
        return secure(p->vm,op,a,out);
    case KCRT__wcsupr_s: return uppercase(p->vm,a,out);
    case KCRT__wcsdup: return duplicate(s,p,m,a[0],out,retry);
    case KCRT_wcspbrk: case KCRT_strcspn: case KCRT_wcstok_s:
        return find_any(s,op,a,out);
    default: return false;
    }
}
