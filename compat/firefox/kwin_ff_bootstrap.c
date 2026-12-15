/* Firefox 157 startup: exact observed contracts, current guest VM only.
 * References: learn.microsoft.com Windows ntifs NtQueryVirtualMemory,
 * sysinfoapi SYSTEM_INFO, winnt RtlPcToFileHeader, memoryapi ReadProcessMemory,
 * winternl RtlNtStatusToDosError, interlockedapi SLIST_HEADER and realtimeapiset.
 * Each guest access goes through the supervisor's checked VM. A crossing into
 * a kernel VA or any request for a foreign process is never forwarded. */
#include "kwin_ff_bootstrap.h"
#include "kwin_time.h"
enum {
    NT=1, KERNEL=2, SYSINFO=4, UTIL=8, INTERLOCKED=16, HEAP=32,
    REALTIME=64, REALTIME1=128, THREADS1=256
};
static const struct { const char *name; u32 flag; } hosts[]={
    {"ntdll.dll",NT},
    {"kernel32.dll",KERNEL},
    {"api-ms-win-core-sysinfo-l1-1-0.dll",SYSINFO},
    {"api-ms-win-core-util-l1-1-0.dll",UTIL},
    {"api-ms-win-core-interlocked-l1-1-0.dll",INTERLOCKED},
    {"api-ms-win-core-heap-l2-1-0.dll",HEAP},
    {"api-ms-win-core-realtime-l1-1-0.dll",REALTIME},
    {"api-ms-win-core-realtime-l1-1-1.dll",REALTIME1},
    {"api-ms-win-core-processthreads-l1-1-1.dll",THREADS1},
};
#define ROW(name,op,argc,mask) {#name,op,argc,mask},
static const struct { const char *name; u32 op,argc,mask; } routes[]={
    KWIN_FF_BOOT_APIS(ROW)
};
#undef ROW
#define MEM(name,op) B_##name=op,
enum { KWIN_MEMORY_APIS(MEM) };
#undef MEM
#define CURRENT UINT64_MAX
#define INVALID_CLASS UINT32_C(0xc0000003)
#define SHORT_INFO UINT32_C(0xc0000004)
#define FAULT UINT32_C(0xc0000005)
#define BAD_HANDLE UINT32_C(0xc0000008)
#define BAD_ARG UINT32_C(0xc000000d)
#define NO_MEMORY UINT32_C(0xc0000017)
#define PARTIAL_COPY UINT32_C(0x8000000d)
#define RW (KWIN_VM_R|KWIN_VM_W)
_Static_assert(ARRAY_LEN(routes)==KFB_FlushInstructionCache-KFB_NtQueryVirtualMemory+1,
               "bootstrap ops contiguous");
bool kwin_ff_boot_op(u64 op) {
    return op>=KFB_NtQueryVirtualMemory && op<=KFB_FlushInstructionCache;
}
bool kwin_ff_boot_enable(struct kwin_ff_boot *s,kwin_vm *vm) {
    if (!s || s->owner || s->key || !vm || kwin_vm_cr3(vm)) return false;
    for (u32 j=0;j<ARRAY_LEN(routes);++j) {
        const u32 op=routes[j].op;
        const u64 va=kwin_invoke_address(op);
        const u8 expected[KWIN_THUNK_LEN]={0xb8,(u8)op,(u8)(op>>8),0,0,0xcd,0x80,0xc3};
        u8 buf[KWIN_THUNK_LEN];
        if (op!=KFB_NtQueryVirtualMemory+j || !va ||
            !kwin_vm_check(vm,va,sizeof buf,KWIN_VM_R|KWIN_VM_X) ||
            kwin_vm_check(vm,va,sizeof buf,KWIN_VM_W) ||
            !kwin_vm_read(vm,buf,va,sizeof buf) ||
            memcmp(buf,expected,sizeof buf)) return false;
    }
    s->owner=vm;
    return true;
}
void kwin_ff_boot_release(struct kwin_ff_boot *s) {
    if (s) {
        volatile u64 *wipe=&s->key;
        *wipe=0;
        s->owner=NULL;
    }
}
u64 kwin_ff_boot_import(const struct kwin_ff_boot *s,const char *dll,
                        const char *name,u16 ordinal) {
    if (!s || !s->owner || !dll || !name || ordinal) return 0;
    for (u32 i=0;i<ARRAY_LEN(hosts);++i) if (!strcmp(hosts[i].name,dll)) {
        for (u32 j=0;j<ARRAY_LEN(routes);++j)
            if ((routes[j].mask&hosts[i].flag) && !strcmp(routes[j].name,name))
                return kwin_invoke_address(routes[j].op);
        break;
    }
    return 0;
}
static bool ret(struct regs *r,u64 value) { r->rax=value; return true; }
static bool error(struct kwin_process *p,struct regs *r,u32 value) {
    r->rax=0;
    return kwin_process_write_error(p,value);
}
/* NTSTATUS values produced by the KamenOS providers, plus common statuses.
 * Do not map unknown statuses to success. Preserve application-defined errors. */
static u32 dos(u32 status) {
    if (status&UINT32_C(0x20000000)) return status;
    if ((status>>16)==0xc007u || (status>>16)==0x8007u) return status&0xffffu;
    switch (status) {
    case 0: return 0;
    case 0x102: return 1460;
    case 0x103: return 997;
    case 0x80000005u: return 234;
    case 0x80000006u: return 18;
    case PARTIAL_COPY: return 299;
    case 0xc0000001u: return 31;
    case 0xc0000002u: return 1;
    case INVALID_CLASS: case BAD_ARG: return 87;
    case SHORT_INFO: return 24;
    case FAULT: return 998;
    case BAD_HANDLE: return 6;
    case 0xc000000fu: return 2;
    case 0xc0000011u: return 38;
    case NO_MEMORY: return 8;
    case 0xc0000018u: case 0xc0000141u: return 487;
    case 0xc0000022u: return 5;
    case 0xc0000023u: return 122;
    case 0xc0000024u: return 6;
    case 0xc0000033u: return 123;
    case 0xc0000034u: return 2;
    case 0xc0000035u: return 183;
    case 0xc000003au: return 3;
    case 0xc0000043u: return 32;
    case 0xc000007bu: return 193;
    case 0xc000007fu: return 112;
    case 0xc00000bbu: return 50;
    case 0xc0000135u: return 126;
    case 0xc0000139u: return 127;
    case 0xc0000225u: return 1168;
    case 0xc0000235u: return 6;
    default: return 317; /* ERROR_MR_MID_NOT_FOUND */
    }
}
static bool query(struct kwin_process *p,struct kwin_memory *memory,
                  struct regs *r,const u64 *a) {
    if (a[0]!=CURRENT) return ret(r,BAD_HANDLE);
    if ((u32)a[2]!=0) return ret(r,INVALID_CLASS); /* MemoryBasicInformation */
    if (a[1]>=KWIN_VM_END) return ret(r,BAD_ARG);
    struct kwin_memory_basic info;
    const u64 bytes=sizeof info;
    if (a[4]<bytes) return ret(r,SHORT_INFO);
    if (!kwin_vm_check(p->vm,a[3],bytes,KWIN_VM_W) ||
        (a[5] && !kwin_vm_check(p->vm,a[5],8,KWIN_VM_W))) return ret(r,FAULT);
    if (a[5] && kwin_vm_overlap(p->vm,a[3],bytes,a[5],8)) return ret(r,BAD_ARG);
    if (!kwin_memory_query_basic(memory,a[1],&info) ||
        !kwin_vm_write(p->vm,a[3],&info,bytes) ||
        (a[5] && !kwin_vm_write(p->vm,a[5],&bytes,8))) return false;
    return ret(r,0);
}
static bool read_self(struct kwin_process *p,struct regs *r,const u64 *a) {
    const bool native=r->rax==KFB_NtReadVirtualMemory;
    const u64 from=a[1],to=a[2],bytes=a[3],written=a[4];
    kwin_vm *vm=p->vm;
    u32 status=0;
    if (a[0]!=CURRENT) status=BAD_HANDLE;
    else if (written && !kwin_vm_check(vm,written,8,KWIN_VM_W)) status=FAULT;
    else if (bytes && (!kwin_vm_check(vm,to,bytes,KWIN_VM_W) ||
                       !kwin_vm_check(vm,from,bytes,KWIN_VM_R))) status=PARTIAL_COPY;
    else if (written && kwin_vm_overlap(vm,to,bytes,written,8)) status=BAD_ARG;
    else if (bytes && from!=to) {
        /* Validate completely before mutating bytes. For overlapping aliases
         * a snapshot is required; bound supervisor allocation to one MiB. */
        const bool overlap=kwin_vm_overlap(vm,from,bytes,to,bytes);
        u8 local[256];
        if (overlap) {
            u8 *buf=bytes<=UINT64_C(1048576)?kmalloc_try(bytes):NULL;
            if (!buf) status=NO_MEMORY;
            else {
                bool ok=kwin_vm_read(vm,buf,from,bytes) && kwin_vm_write(vm,to,buf,bytes);
                memset(buf,0,bytes);
                kfree(buf);
                if (!ok) return false;
            }
        } else {
            for (u64 n=0;n<bytes;) {
                const u64 chunk=MIN(bytes-n,sizeof local);
                if (!kwin_vm_read(vm,local,from+n,chunk) ||
                    !kwin_vm_write(vm,to+n,local,chunk)) return false;
                n+=chunk;
            }
        }
    }
    if (!status && written && !kwin_vm_write(vm,written,&bytes,8)) return false;
    return native ? ret(r,status) : status ? error(p,r,dos(status)) : ret(r,1);
}
/* Always route through the actual owner so that reserve/commit, old
 * protection, zero-on-reuse, NX, and abstract heap failures stay identical. */
static bool virtual_ex(struct kwin_process *p,struct kwin_memory *memory,
                       struct regs *r,const u64 *a) {
    if (a[0]!=CURRENT) return error(p,r,6);
    struct regs call={.rax=r->rax==KFB_VirtualAllocEx?B_VirtualAlloc:
                         r->rax==KFB_VirtualFreeEx?B_VirtualFree:B_VirtualProtect,
                      .rcx=a[1],.rdx=a[2],.r8=a[3],.r9=a[4]};
    return kwin_memory_call(memory,&call) && ret(r,call.rax);
}
static bool pc_header(struct kwin_process *p,struct kwin_memory *m,struct regs *r,const u64 *a) {
    u64 base=0;
    if (a[0]<KWIN_VM_END) {
        struct kwin_memory_basic info;
        if (!kwin_memory_query_basic(m,a[0],&info)) return false;
        if (info.type==0x1000000) base=info.allocation;
    }
    return kwin_vm_write(p->vm,a[1],&base,8) && ret(r,base);
}
struct system_info64 {
    u16 architecture,reserved;
    u32 pagesize;
    u64 lowest,highest,active;
    u32 processors,type,granularity;
    u16 level,revision;
};
_Static_assert(sizeof(struct system_info64)==48 && offsetof(struct system_info64,level)==44,
               "Win64 SYSTEM_INFO");
/* CPUID is also a serializing instruction on this single x86-64 CPU. */
static u32 cpu_version(void) {
    u32 a,b,c,d;
    __asm__ volatile ("cpuid":"=a"(a),"=b"(b),"=c"(c),"=d"(d):"a"(1),"c"(0):"memory");
    return a;
}
static bool system_info(struct kwin_process *p,struct regs *r,u64 dest) {
    u32 cpu=cpu_version(),family=(cpu>>8)&15u,model=(cpu>>4)&15u;
    if (family==6 || family==15) model|=(cpu>>12)&0xf0u;
    if (family==15) family+=(cpu>>20)&255u;
    const struct system_info64 info={
        .architecture=9,.pagesize=KWIN_VM_PAGE_SIZE,
        .lowest=KWIN_VM_LOW,.highest=KWIN_VM_END-1,.active=1,
        .processors=1,.type=8664,.granularity=65536,
        .level=(u16)family,.revision=(u16)((model<<8)|(cpu&15u))
    };
    return kwin_vm_write(p->vm,dest,&info,sizeof info) && ret(r,0);
}
static bool pointer_key(struct kwin_ff_boot *s) {
    if (s->key) return true;
#if defined(__x86_64__) && !defined(KWIN_GUARD_DENY_RDRAND)
    u32 a,b,c,d;
    __asm__ volatile ("cpuid":"=a"(a),"=b"(b),"=c"(c),"=d"(d):"a"(1),"c"(0));
    if (!(c&(1u<<30))) return false;
    for (unsigned j=0;j<10;j++) {
        u64 word;
        u8 ok;
        __asm__ volatile("rdrand %0; setc %1":"=&r"(word),"=qm"(ok)::"cc");
        if (ok && word && word!=UINT64_MAX) { s->key=word; return true; }
    }
#endif
    return false;
}
static bool translate(struct kwin_ff_boot *s,struct regs *r,u64 word) {
    if (!pointer_key(s)) return false;
    const unsigned shift=1u+(unsigned)(s->key%63u);
    if (r->rax==KFB_EncodePointer) {
        word^=s->key;
        return ret(r,(word<<shift)|(word>>(64u-shift)));
    }
    return ret(r,((word>>shift)|(word<<(64u-shift)))^s->key);
}
/* Win64 16-byte SLIST_HEADER: depth in bits 0..15 and sequence in 16..63
 * of word zero, aligned Next in word one. The supervisor serializes calls
 * and guest execution on one CPU. Do not retain or follow guest links as
 * authority, and never make an unvalidated guest user pointer a C pointer. */
static bool slist(struct kwin_process *p,struct regs *r,const u64 *a) {
    kwin_vm *vm=p->vm;
    const u64 head=a[0],node=a[1];
    if ((head&15) || !kwin_vm_check(vm,head,16,RW)) return false;
    u64 h[2]={0};
    if (r->rax==KFB_InitializeSListHead)
        return kwin_vm_write(vm,head,h,sizeof h) && ret(r,0);
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    if (!kwin_vm_read(vm,h,head,sizeof h) || (h[1]&15)) return false;
    const u64 prior=h[1];
    const u64 seq=(h[0]&~UINT64_C(0xffff))+UINT64_C(0x10000);
    if (r->rax==KFB_InterlockedPushEntrySList) {
        if ((node&15) || !kwin_vm_check(vm,node,8,RW) ||
            kwin_vm_overlap(vm,head,16,node,8) || node==prior ||
            !kwin_vm_write(vm,node,&prior,8)) return false;
        h[0]=seq|((h[0]+1)&UINT64_C(0xffff));
        h[1]=node;
    } else {
        if (!prior) return ret(r,0);
        h[0]=seq;
        h[1]=0;
    }
    if (!kwin_vm_write(vm,head,h,sizeof h)) return false;
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    return ret(r,prior);
}
static bool ticks(struct kwin_process *p,struct regs *r,u64 out) {
    /* KamenOS has no suspend state. Both queries sample the same calibrated
     * TSC since boot, with microsecond resolution in 100 ns units. */
    const u64 us=time_us();
    if (!tsc_hz || us>UINT64_MAX/10) return false;
    const u64 n=us*10;
    const bool precise=r->rax==KFB_QueryUnbiasedInterruptTimePrecise;
    if (!kwin_vm_write(p->vm,out,&n,sizeof n)) return !precise && error(p,r,998);
    return ret(r,precise?0:1);
}
bool kwin_ff_boot_call(struct kwin_ff_boot *s,struct kwin_process *p,
                       struct kwin_memory *memory,struct regs *r) {
    if (!s || !s->owner || !p || p->vm!=s->owner || !kwin_process_ready(p) ||
        !kwin_memory_owned_by(memory,p) || !r || (r->cs&3)!=3 ||
        !kwin_ff_boot_op(r->rax)) return false;
    u64 a[12];
    if (!kwin_invoke_args(p->vm,r,routes[r->rax-KFB_NtQueryVirtualMemory].argc,a)) return false;
    switch (r->rax) {
    case KFB_NtQueryVirtualMemory: return query(p,memory,r,a);
    case KFB_NtReadVirtualMemory: case KFB_ReadProcessMemory: return read_self(p,r,a);
    case KFB_RtlNtStatusToDosError: return ret(r,dos((u32)a[0]));
    case KFB_RtlQueryPerformanceCounter: case KFB_GetSystemTimePreciseAsFileTime: {
        u32 last=0;
        struct regs t={.rax=r->rax==KFB_RtlQueryPerformanceCounter ?
                            KWIN_TIME_QueryPerformanceCounter : KWIN_TIME_GetSystemTimeAsFileTime,
                       .rcx=a[0]};
        return kwin_time_dispatch(p->vm,&t,&last) && ret(r,t.rax);
    }
    case KFB_VirtualAllocEx: case KFB_VirtualFreeEx: case KFB_VirtualProtectEx:
        return virtual_ex(p,memory,r,a);
    case KFB_IsBadReadPtr: return ret(r,a[1] && !kwin_vm_check(p->vm,a[0],a[1],KWIN_VM_R));
    case KFB_GetSystemInfo: case KFB_GetNativeSystemInfo: return system_info(p,r,a[0]);
    case KFB_GetCurrentProcessorNumber: return ret(r,0); /* uniprocessor: CPU 0 */
    case KFB_FlushProcessWriteBuffers: __atomic_thread_fence(__ATOMIC_SEQ_CST); return ret(r,0);
    case KFB_RtlPcToFileHeader: return pc_header(p,memory,r,a);
    case KFB_EncodePointer: case KFB_DecodePointer: return translate(s,r,a[0]);
    case KFB_InitializeSListHead: case KFB_InterlockedPushEntrySList:
    case KFB_InterlockedFlushSList: return slist(p,r,a);
    case KFB_GetCurrentPackageFullName:
        /* Authenticated standalone installer, never a packaged/AppX launch. */
        return ret(r,kwin_vm_check(p->vm,a[0],4,RW)?15700:87);
    case KFB_LocalFree: {
        if (!a[0]) return ret(r,0);
        /* Fixed allocations only. Never free arbitrary addresses or handle
         * values; the heap service validates that the block is live. */
        struct regs f={.rax=B_HeapFree,.rcx=KWIN_HEAP_VA,.r8=a[0]};
        return kwin_memory_call(memory,&f) && ret(r,f.rax?0:a[0]);
    }
    case KFB_QueryUnbiasedInterruptTime: case KFB_QueryUnbiasedInterruptTimePrecise:
        return ticks(p,r,a[0]);
    case KFB_FlushInstructionCache:
        if (a[0]!=CURRENT) return error(p,r,6);
        if (a[1] && a[2] && !kwin_vm_check(p->vm,a[1],a[2],KWIN_VM_R)) return error(p,r,998);
        (void)cpu_version();
        return ret(r,1);
    default: return false;
    }
}
