/* Static x64 image table lookup and bounded registration. This module
 * interprets immutable metadata and can dispatch checked user-mode SEH
 * only for an independently admitted process. No PE runs in the kernel.
 * https://learn.microsoft.com/en-us/cpp/build/exception-handling-x64
 * https://learn.microsoft.com/en-us/windows/win32/api/winnt/nf-winnt-rtllookupfunctionentry
 * https://learn.microsoft.com/en-us/windows/win32/api/winnt/nf-winnt-rtladdfunctiontable */
#include "kwin_ff_unwind.h"
#include "kwin_enter.h"
#include "kwin_ff_duo.h"
#include "kwin_guest_overlap.h"

#define RO KWIN_VM_R
#define RW (KWIN_VM_R|KWIN_VM_W)
#define RX (KWIN_VM_R|KWIN_VM_X)
#define PDATA_ROW 12u
#define HISTORY_BYTES (24u + 12u * 16u)
_Static_assert(sizeof(struct ku_function)==PDATA_ROW,"AMD64 RUNTIME_FUNCTION layout");

#define KU_RETURN UINT64_C(0x4e2f0000)
#define KU_EXIT (KU_RETURN+16)
#define KU_LEAF_END UINT64_C(0x6000a040)
#define KU_MAX_FRAMES 128u
/* RCX carries EXCEPTION_DISPOSITION, the guest return value in EAX.
 * These are private RX service continuations, never import candidates. */
static const u8 return_code[]={0x89,0xc1,0xb8,(u8)KU_RESUME,(u8)(KU_RESUME>>8),0,0,
                               0xcd,0x80,0x0f,0x0b};
static const u8 exit_code[]={0xb8,2,0,0,0,0xcd,0x80,0x0f,0x0b};
static bool eh_map(kwin_vm *vm) {
    u8 page[4096];
    memset(page,0xcc,sizeof page);
    memcpy(page,return_code,sizeof return_code);
    memcpy(page+16,exit_code,sizeof exit_code);
    return kwin_vm_map(vm,KU_RETURN,sizeof page,RX,page,sizeof page);
}
static bool eh_gates(const kwin_vm *vm) {
    u8 buf[32];
    return kwin_vm_check(vm,KU_RETURN,4096,RX) && !kwin_vm_check(vm,KU_RETURN,1,KWIN_VM_W) &&
        kwin_vm_read(vm,buf,KU_RETURN,sizeof buf) && !memcmp(buf,return_code,sizeof return_code) &&
        !memcmp(buf+16,exit_code,sizeof exit_code);
}
bool kwin_ff_unwind_arm(struct kwin_ff_unwind *s,void *ctx,kwin_ff_eh_active active) {
    if (!s || !ctx || !active || !s->bound || !s->process || !s->owner || s->active ||
        s->ctx || s->terminal || s->event.awaiting || s->process->vm!=s->owner ||
        !kwin_process_ready(s->process) || !eh_gates(s->owner)) return false;
    s->active=active;
    s->ctx=ctx;
    return true;
}
bool kwin_ff_unwind_exited(const struct kwin_ff_unwind *s,const kwin_vm *vm,u64 rip,u64 code) {
    return s && s->bound && s->terminal && s->owner==vm && code==s->status &&
        rip==KU_EXIT+sizeof exit_code-2 && eh_gates(vm);
}

bool kwin_ff_unwind_op(u64 op) { return (op>=KU_BACKTRACE && op<=KU_WER_REMOVE) || (op>=KU_LOOKUP && op<=KU_RAISE); }
bool kwin_ff_unwind_open(struct kwin_ff_unwind *s,kwin_vm *vm) {
    if (!s || s->owner || s->process || s->bound || !vm || kwin_vm_cr3(vm)) return false;
    for (u32 op=KU_BACKTRACE;op<=KU_RAISE;++op) {
        if (!kwin_ff_unwind_op(op)) continue;
        const u64 va=kwin_invoke_address(op);
        const u8 expected[KWIN_THUNK_LEN]={0xb8,(u8)op,(u8)(op>>8),0,0,0xcd,0x80,0xc3};
        u8 buf[sizeof expected];
        if (!kwin_vm_check(vm,va,sizeof buf,RX) || kwin_vm_check(vm,va,sizeof buf,KWIN_VM_W) ||
            !kwin_vm_read(vm,buf,va,sizeof buf) || memcmp(buf,expected,sizeof buf)) return false;
    }
    if (!eh_map(vm)) return false;
    memset(s,0,sizeof *s);
    s->owner=vm;
    return true;
}
u64 kwin_ff_unwind_import(const struct kwin_ff_unwind *s,const char *dll,
                           const char *name,u16 ordinal) {
    if (!s || !s->owner || !dll || !name || ordinal) return 0;
    bool nt=!strcasecmp(dll,"ntdll.dll");
    bool rt=!strcasecmp(dll,"api-ms-win-core-rtlsupport-l1-1-0.dll");
    bool kernel=!strcasecmp(dll,"kernel32.dll");
    if (!strcasecmp(dll,"api-ms-win-core-errorhandling-l1-1-1.dll")) {
        if (!strcmp(name,"AddVectoredExceptionHandler")) return kwin_invoke_address(KU_ADD_VEH);
        if (!strcmp(name,"RemoveVectoredExceptionHandler")) return kwin_invoke_address(KU_REMOVE_VEH);
    }
    if (kernel) {
        if (!strcmp(name,"WerRegisterRuntimeExceptionModule")) return kwin_invoke_address(KU_WER_ADD);
        if (!strcmp(name,"WerUnregisterRuntimeExceptionModule")) return kwin_invoke_address(KU_WER_REMOVE);
        if (!strcmp(name,"DebugBreak")) return kwin_invoke_address(KU_BREAK);
        if (!strcmp(name,"SetUnhandledExceptionFilter")) return kwin_invoke_address(KU_FILTER);
        if (!strcmp(name,"RtlUnwindEx")) return kwin_invoke_address(KU_UNWIND_EX);
        if (!strcmp(name,"RtlUnwind")) return kwin_invoke_address(KU_UNWIND);
    }
    if ((kernel || !strcasecmp(dll,"api-ms-win-core-errorhandling-l1-1-0.dll")) &&
        !strcmp(name,"RaiseException")) return kwin_invoke_address(KU_RAISE);
    if (nt || rt || kernel) {
        if (!strcmp(name,"RtlCaptureStackBackTrace")) return kwin_invoke_address(KU_BACKTRACE);
        if (!strcmp(name,"RtlLookupFunctionEntry")) return kwin_invoke_address(KU_LOOKUP);
        if (rt && !strcmp(name,"RtlCaptureContext")) return kwin_invoke_address(KU_CAPTURE);
        if (rt && !strcmp(name,"RtlVirtualUnwind")) return kwin_invoke_address(KU_VIRTUAL);
        if ((nt || rt) && !strcmp(name,"RtlAddFunctionTable")) return kwin_invoke_address(KU_ADD);
    }
    return 0;
}
static bool ro(const kwin_vm *vm,u64 addr,u32 n) {
    struct kwin_vm_view v;
    return n && kwin_vm_query(vm,addr,&v) && v.access==RO && !v.section && !v.arena &&
        addr<v.limit && n<=v.limit-addr && kwin_vm_check(vm,addr,n,RO);
}
static bool in_section(const struct ku_module *m,u32 off,u32 n,u32 flags) {
    const struct kwin_pe_plan *p=m->plan;
    if (!n || !kdspan(off,n,p->image_size) || off<p->headers_size) return false;
    const u32 sec=kd32(m->stage+60)+24+240;
    for (u32 j=0;j<p->section_count;++j) {
        const struct kwin_pe_section *a=p->sections+j;
        if (off<a->rva) break;
        if (a->flags==flags && kdspan(off-a->rva,n,a->file_size) &&
            kdspan(off-a->rva,n,kd32(m->stage+sec+40*j+8))) return true;
    }
    return false;
}
static bool data(const struct ku_module *m,u32 off,u32 n) {
    return in_section(m,off,n,KWIN_PE_R);
}
static bool code(const struct ku_module *m,u32 off,u32 n) {
    return in_section(m,off,n,KWIN_PE_R|KWIN_PE_X);
}
static struct ku_function row(const struct ku_module *m,u32 i) {
    const u8 *p=m->stage+m->pdata+PDATA_ROW*i;
    return (struct ku_function){kd32(p),kd32(p+4),kd32(p+8)};
}
/* Find the first static entry whose end exceeds the address. */
static u32 lower(const struct ku_module *m,u32 address) {
    u32 lo=0,hi=m->count;
    while (lo<hi) {
        u32 mid=lo+(hi-lo)/2u;
        if (row(m,mid).limit<=address) lo=mid+1;
        else hi=mid;
    }
    return lo;
}
static bool nonvolatile(u32 reg) {
    return reg==3 || (reg>=5 && reg<=7) || (reg>=12 && reg<=15);
}
/* Reject unsupported operator/version combinations at registration rather
 * than guessing the slot count later. Inspect each operand only after its
 * declared array has been bounded. PE32+ padded slots are not opcodes. */
static bool codes(const u8 *u,u32 length) {
    u32 version=u[0]&7,prolog=u[1],count=u[2],frame=u[3]&15;
    if (prolog>length || (frame?!nonvolatile(frame):u[3]!=0)) return false;
    u32 i=0,last=prolog;
    if (version==2) {
        /* These five release entries describe the sole epilog at the
         * end of a routine, followed by one padding epilog slot. */
        if (count<2 || !u[4] || u[4]>length-prolog || u[5]!=0x16 ||
            u[6] || u[7]!=6) return false;
        i=2;
    } else if (version!=1) return false;
    while (i<count) {
        const u8 *c=u+4+2*i;
        u32 kind=c[1]&15,reg=c[1]>>4,extra=0;
        if (c[0]>last) return false;
        last=c[0];
        switch (kind) {
        case 0: if (!nonvolatile(reg)) return false; break;
        case 1: if (reg) return false; extra=1; break;
        case 2: break;
        case 3: if (!frame || (reg && reg!=(u[3]>>4))) return false; break;
        case 4: if (!nonvolatile(reg)) return false; extra=1; break;
        case 8: if (reg<6) return false; extra=1; break;
        default: return false;
        }
        if (i+extra>=count || (kind==1 && !kd16(c+2))) return false;
        i+=1+extra;
    }
    return true;
}
static bool inspect_record(const struct ku_module *m,const struct ku_function *f,
                           u32 which,u32 *flags) {
    if (f->first>=f->limit || !code(m,f->first,f->limit-f->first) ||
        (f->info&3u) || !data(m,f->info,4)) return false;
    const u8 *u=m->stage+f->info;
    u32 n=4u+2u*((u[2]+1u)&~1u);
    u32 actor=u[0]>>3;
    if (actor>4 || !data(m,f->info,n+(actor==4?12u:actor?4u:0u)) ||
        !codes(u,f->limit-f->first)) return false;
    if (actor==4) {
        u32 first=kd32(u+n),idx=lower(m,first);
        if (idx>=which || idx>=m->count) return false;
        struct ku_function prior=row(m,idx);
        if (prior.first!=first || prior.limit!=kd32(u+n+4) ||
            prior.info!=kd32(u+n+8) || u[3]!=m->stage[prior.info+3]) return false;
    } else if (actor && !code(m,kd32(u+n),1)) return false;
    *flags=actor;
    return true;
}
/* Do not trust a guest-modified PEB or a retained pointer into guest memory.
 * Compare immutable data/execute regions in their entirety with the verified
 * secondary image including slot preparation, with actual VM permissions. */
static bool fixed(const struct ku_module *m,const kwin_vm *vm) {
    u8 page[1024];
    for (u32 i=0;i<m->plan->section_count;++i) {
        const struct kwin_pe_section *q=m->plan->sections+i;
        if (q->flags&KWIN_PE_W) continue;
        u32 mode=(q->flags&KWIN_PE_X)?RX:RO;
        if (!kdspan(q->rva,q->size,m->plan->image_size) || !q->size ||
            (mode==RO ? !ro(vm,m->base+q->rva,q->size) :
                        !kwin_vm_check(vm,m->base+q->rva,q->size,mode))) return false;
        for (u32 j=0;j<q->size;j+=sizeof page) {
            u32 n=MIN((u32)sizeof page,q->size-j);
            if (!kwin_vm_read(vm,page,m->base+q->rva+j,n) ||
                memcmp(page,m->stage+q->rva+j,n)) return false;
        }
    }
    return true;
}
static bool module(struct kwin_ff_unwind *s,u32 index,const struct kwin_pe_plan *plan,
                   const u8 *img,u64 base,u32 image_size) {
    static const u32 expected[KU_IMAGES]={1011,1085,1366,384,108};
    if (!img || !plan || !kdvalid(plan,image_size) ||
        image_size!=plan->image_size || plan->headers_size<64 ||
        base<KWIN_VM_LOW || base>KWIN_VM_END-image_size) return false;
    u32 nt=kd32(img+60);
    if (!kdspan(nt,24+240+40*plan->section_count,plan->headers_size) ||
        kd16(img)!=0x5a4d || kd32(img+nt)!=0x4550 || kd16(img+nt+4)!=0x8664 ||
        kd16(img+nt+20)!=240 || kd16(img+nt+24)!=0x20b ||
        kd32(img+nt+24+108)!=16) return false;
    const u8 *dir=img+nt+24+112+3*8;
    struct ku_module *m=s->image+index;
    *m=(struct ku_module){.plan=plan,.stage=img,.base=base,
         .pdata=kd32(dir),.count=kd32(dir+4)/PDATA_ROW};
    if (m->count!=expected[index] || (m->pdata&3u) || kd32(dir+4)%PDATA_ROW ||
        !data(m,m->pdata,m->count*PDATA_ROW) || !fixed(m,s->owner)) return false;
    u32 end=0;
    for (u32 i=0;i<m->count;++i) {
        struct ku_function f=row(m,i);
        if (f.first<end || f.first>=f.limit || !code(m,f.first,f.limit-f.first)) return false;
        end=f.limit;
    }
    for (u32 i=0;i<m->count;++i) {
        struct ku_function f=row(m,i);
        u32 flags;
        if (!inspect_record(m,&f,i,&flags)) return false;
        ++s->rows;
        s->chained+=flags==4;
        s->handlers+=(flags&3u)!=0;
    }
    return true;
}
bool kwin_ff_unwind_bind(struct kwin_ff_unwind *s,const struct kwin_ff_order *o) {
    if (!s || s->bound || s->process || s->rows || !o || o->graph.count!=KU_IMAGES ||
        o->graph.failed || o->graph.linked || o->nsteps!=8 ||
        !kwin_process_ready(&o->process) || o->process.vm!=s->owner) return false;
    if (!o->callbacks.guard || o->callbacks.order!=o || !o->callbacks.guard->seeded ||
        !o->callbacks.guard->indexed || !o->callbacks.guard->pair.seeded) return false;
    s->guard=o->callbacks.guard;
    for (u32 i=0;i<KU_IMAGES;++i) {
        const struct kwin_dll_module *a=o->graph.modules+i;
        if (!module(s,i,a->plan,a->image,a->base,a->image_size)) return false;
    }
    if (s->rows!=3954 || s->handlers!=682 || s->chained!=412) return false;
    s->process=&o->process;
    s->bound=true;
    return true;
}

/* Private diagnostic process: only signed vcruntime140.dll in its actual
 * location, no Mozilla executable, other runtime or synthetic exception
 * metadata. The caller retains its verified staging copy through teardown.
 * No general-purpose low-trust entry point and no live execution grant. */
bool kwin_ff_unwind_bind_leaf(struct kwin_ff_unwind *s,struct kwin_process *p,
                             const struct kwin_pe_plan *plan,const u8 *mapped_source,
                             const struct kwin_five_guard *g) {
    if (!s || s->bound || s->process || s->guard || s->rows || !p || p->active ||
        p->vm!=s->owner || !kwin_process_ready(p) || !plan || !mapped_source ||
        !g || !g->seeded || !g->indexed || !g->pair.seeded || !g->pair.indexed) return false;
    const struct kwin_crt_guard *a=g->crt+1;
    if (a->base!=UINT64_C(0x182000000) || a->image_size!=0x2c000 || a->eh_count!=15 ||
        a->guard_flags!=0x10417500u || a->gfids_count!=107 || a->cookie_rva!=0x26040 ||
        plan->entry_rva!=0x1ba60 || plan->image_size!=a->image_size) return false;
    for (u32 j=0;j<KU_IMAGES;++j) {
        if (j==3) continue;
        u64 base=j<2?g->pair.config[j].base:g->crt[j-2].base;
        u32 n=j<2?g->pair.config[j].image_size:g->crt[j-2].image_size;
        struct kwin_vm_view v;
        if (!kwin_vm_query(s->owner,base,&v) || v.access || v.allocation || v.limit<base+n)
            return false;
    }
    if (!module(s,3,plan,mapped_source,a->base,a->image_size) ||
        s->image[3].pdata!=0x27000 || s->rows!=384 || s->handlers!=29 || s->chained!=144 ||
        !ro(s->owner,a->base+plan->iat_rva,plan->iat_size)) return false;
    s->guard=g;
    s->process=p;
    s->leaf=true;
    s->bound=true;
    return true;
}

bool kwin_ff_unwind_bind_duo(struct kwin_ff_unwind *s,struct kwin_process *p,
                            const struct kwin_dll_registry *r,const struct kwin_five_guard *g) {
    if (!s || s->bound || s->process || s->guard || s->rows || !p || p->active ||
        p->vm!=s->owner || !kwin_process_ready(p) || p->image_base!=KFP_DRIVER ||
        !r || !r->linked || r->failed || r->count!=4 || r->order_count!=2 ||
        r->order[0]!=2 || r->order[1]!=3 || !g || !g->seeded || !g->indexed ||
        !g->pair.seeded || !g->pair.indexed) return false;
    for (u32 j=0;j<3;++j) {
        u64 base=j<2?g->pair.config[j].base:g->crt[0].base;
        u32 n=j<2?g->pair.config[j].image_size:g->crt[0].image_size;
        struct kwin_vm_view v;
        if (!kwin_vm_query(s->owner,base,&v) || v.access || v.allocation || v.limit<base+n)
            return false;
    }
    for (u32 i=0;i<2;++i) {
        const struct kwin_dll_module *m=r->modules+2+i;
        const struct kwin_crt_guard *a=g->crt+1+i;
        if (m->kind!=KWIN_DLL_PRIVATE || m->base!=(i?KFP_BASE:KFR_BASE) ||
            m->image_size!=(i?KFP_SIZE:KFR_SIZE) || m->entry_rva!=(i?0x44a0u:0x1ba60u) ||
            a->base!=m->base || a->image_size!=m->image_size || a->guard_flags!=0x10417500u ||
            a->eh_count!=(i?6u:15u) || a->gfids_count!=(i?14u:107u) ||
            !module(s,3+i,m->plan,m->image,m->base,m->image_size) ||
            s->image[3+i].pdata!=(i?0x9000u:0x27000u) ||
            !ro(s->owner,m->base+m->plan->iat_rva,m->plan->iat_size)) return false;
    }
    if (s->rows!=492 || s->handlers!=39 || s->chained!=174) return false;
    s->guard=g;
    s->process=p;
    s->duo=true;
    s->bound=true;
    return true;
}

/* Release-specific three-runtime, four-library and full five-image
 * profiles. Private unwind roots must match their own fixed drivers
 * and genuine validated DLL, TLS or primary entry edges.
 * Keep image indexes in the same canonical order as the five-file set.
 * A trusted typed binder must validate all imports before this stage. */
#define KU_TRIO_DRIVER UINT64_C(0x6000e000)
#define KU_MAIN_DRIVER UINT64_C(0x60012000)
#define KU_MAIN_BASE UINT64_C(0x140000000)
#define KU_QUAD_DRIVER UINT64_C(0x60010000)
#define KU_MOZ_BASE UINT64_C(0x180000000)
#define KU_CPP_BASE UINT64_C(0x181000000)
static bool entry_edge(const kwin_vm *vm,u64 pc,u64 slot,u64 entry) {
    u64 va=0;
    u8 call[6];
    return slot>pc && slot-pc<0x80000000u && kwin_vm_check(vm,pc-6,7,RX) &&
        !kwin_vm_check(vm,pc-6,1,KWIN_VM_W) && !kwin_vm_check(vm,pc,1,KWIN_VM_W) &&
        kwin_vm_read(vm,call,pc-6,6) && call[0]==0xff && call[1]==0x15 &&
        kd32(call+2)==slot-pc && ro(vm,slot,8) && kwin_vm_read(vm,&va,slot,8) &&
        va==entry && kwin_vm_check(vm,va,1,RX);
}
static bool bind_runtime_group(struct kwin_ff_unwind *s,struct kwin_process *p,
                             const struct kwin_dll_registry *r,const struct kwin_five_guard *g,bool moz,bool exe) {
    const u64 driver=moz?KU_QUAD_DRIVER:KU_TRIO_DRIVER;
    const u64 main=exe?KU_MAIN_BASE:driver;
    if (exe && !moz) return false;
    if (!s || s->bound || s->process || s->guard || s->rows || !p || p->active ||
        p->vm!=s->owner || !kwin_process_ready(p) || p->image_base!=main ||
        !r || !r->linked || r->failed || r->count!=(exe?12u:moz?8u:5u) || r->order_count!=(moz?4u:3u) ||
        r->modules[0].kind!=KWIN_DLL_MAIN || r->modules[0].base!=main ||
        r->modules[0].image_size!=(exe?0x10a000u:8192u) || r->modules[1].kind!=KWIN_DLL_BUILTIN ||
        r->modules[1].base!=KWIN_THUNK_VA || r->modules[1].image_size!=8192 ||
        !g || !g->seeded || !g->indexed || !g->pair.seeded || !g->pair.indexed) return false;
    for (u32 j=0;j<(exe?0u:moz?1u:2u);++j) {
        u64 base=g->pair.config[j].base;
        struct kwin_vm_view v;
        if (!kwin_vm_query(s->owner,base,&v) || v.access || v.allocation ||
            v.limit<base+g->pair.config[j].image_size) return false;
    }
    static const struct {
        u64 base;
        u32 index,size,entry,pdata,gfids,eh,dependencies,cookie,slot;
    } rel[3]={
        {KFR_BASE,3,KFR_SIZE,0x1ba60,0x27000,107,15,0,0x26040,0x20148},
        {KFP_BASE,4,KFP_SIZE,0x44a0,0x9000,14,6,4,0x8040,0x5100},
        {KU_CPP_BASE,2,0x9d000,0x60710,0x96000,1209,145,12,0x927c0,0x63638}
    };
    for (u32 i=0;i<3;++i) {
        const struct kwin_dll_module *m=r->modules+2+i;
        u32 k=rel[i].index,slot=rel[i].slot;
        const struct kwin_crt_guard *a=g->crt+k-2;
        if (r->order[i]!=i+2 || m->kind!=KWIN_DLL_PRIVATE ||
            !m->pinned || !m->refs || m->dependencies!=rel[i].dependencies ||
            m->base!=rel[i].base || m->image_size!=rel[i].size || m->entry_rva!=rel[i].entry ||
            !m->plan || m->plan->entry_rva!=m->entry_rva || a->base!=m->base ||
            a->image_size!=m->image_size || a->guard_flags!=0x10417500u ||
            a->eh_count!=rel[i].eh || a->gfids_count!=rel[i].gfids ||
            a->cookie_rva!=rel[i].cookie || !module(s,k,m->plan,m->image,m->base,m->image_size) ||
            s->image[k].pdata!=rel[i].pdata ||
            !ro(s->owner,m->base+m->plan->iat_rva,m->plan->iat_size) ||
            !ro(s->owner,m->base+slot,24) || kd64(m->image+slot)!=KFF_CHECK_VA ||
            kd64(m->image+slot+16)!=KFF_DISPATCH_VA ||
            !entry_edge(s->owner,driver+0x40+0x50*i,driver+4096+8*i,
                        m->base+m->entry_rva)) return false;
    }
    const struct ku_module *cpp=s->image+2;
    if (s->rows!=1858 || s->handlers!=617 || s->chained!=390 ||
        cpp->plan->iat_rva!=0x63000 || cpp->plan->iat_size!=0x638 ||
        kd64(cpp->stage+0x63268)!=KFR_BASE+0x1a920 ||
        kd64(cpp->stage+0x632f0)!=KFP_BASE+0x4350 ||
        kd64(s->image[4].stage+0x5098)!=KFR_BASE+0x1a920) return false;
    if (moz) {
        const struct kwin_dll_module *m=r->modules+5;
        const struct kwin_lcfg *a=g->pair.config+1;
        if (r->order[3]!=5 || m->kind!=KWIN_DLL_PRIVATE ||
            !m->pinned || !m->refs || m->dependencies!=28 || !m->plan ||
            m->base!=KU_MOZ_BASE || m->image_size!=0xb9000 || m->entry_rva!=0x53640 ||
            m->plan->entry_rva!=m->entry_rva || m->plan->iat_rva!=0xaa578 ||
            m->plan->iat_size!=0x8c0 || a->base!=m->base || a->image_size!=m->image_size ||
            a->guard_flags!=0x500 || a->gfids_count!=553 || a->cookie_rva!=0xae040 ||
            !module(s,1,m->plan,m->image,m->base,m->image_size) || s->image[1].pdata!=0xb2000 ||
            s->rows!=2943 || s->handlers!=628 || s->chained!=395 ||
            !ro(s->owner,m->base+0xaa578,0x8c0) || !ro(s->owner,m->base+0xa2458,24) ||
            !ro(s->owner,m->base+0xa24f8,16) || kd64(m->image+0xa2458)!=KFF_CHECK_VA ||
            kd64(m->image+0xa2468)!=KFF_DISPATCH_VA ||
            kd64(m->image+0xaab50)!=KFR_BASE+0x1a920 || kd64(m->image+0xaaba8)!=KFP_BASE+0x4350 ||
            kd64(m->image+0xa24f8)!=m->base+0x52090 || kd64(m->image+0xa2500) ||
            !entry_edge(s->owner,driver+0x130,driver+4096+24,m->base+0x52090) ||
            !entry_edge(s->owner,driver+0x180,driver+4096+32,m->base+m->entry_rva) ||
            r->modules[6].kind!=KWIN_DLL_BUILTIN || r->modules[6].base!=0x60014000 ||
            r->modules[6].image_size!=4096 || !ro(s->owner,0x60014000,4096) ||
            r->modules[7].kind!=KWIN_DLL_BUILTIN || r->modules[7].base!=0x4e130000 ||
            r->modules[7].image_size!=4096 || !ro(s->owner,0x4e130000,4096)) return false;
    }
    if (exe) {
        const struct kwin_dll_module *m=r->modules;
        const struct kwin_lcfg *a=g->pair.config;
        if (!m->pinned || !m->refs || m->dependencies!=0x3c || !m->plan ||
            m->entry_rva!=0x3aeb0 || m->plan->entry_rva!=m->entry_rva ||
            m->plan->iat_rva!=0x6f9d8 || m->plan->iat_size!=0xab8 ||
            a->base!=main || a->image_size!=m->image_size || a->guard_flags!=0x500 ||
            a->gfids_count!=303 || a->cookie_rva!=0x75040 || a->taken_iat_count!=1 ||
            !module(s,0,m->plan,m->image,m->base,m->image_size) || s->image[0].pdata!=0x76000 ||
            s->rows!=3954 || s->handlers!=682 || s->chained!=412 ||
            !ro(s->owner,main+0x6f9d8,0xab8) || !ro(s->owner,main+0x6d9b0,24) ||
            !ro(s->owner,main+0x6da38,24) || kd64(m->image+0x6d9b0)!=KFF_CHECK_VA ||
            kd64(m->image+0x6d9c0)!=KFF_DISPATCH_VA ||
            kd64(m->image+0x70208)!=KFR_BASE+0x1a920 || kd64(m->image+0x70248)!=KFP_BASE+0x4350 ||
            kd64(m->image+0x6da38)!=main+0x34a80 || kd64(m->image+0x6da40)!=main+0x38120 ||
            kd64(m->image+0x6da48) ||
            !entry_edge(s->owner,KU_MAIN_DRIVER+0x40,KU_MAIN_DRIVER+4096,main+0x3aeb0) ||
            !entry_edge(s->owner,KU_MAIN_DRIVER+0x140,KU_MAIN_DRIVER+4104,main+0x34a80) ||
            !entry_edge(s->owner,KU_MAIN_DRIVER+0x190,KU_MAIN_DRIVER+4112,main+0x38120))
            return false;
        for (u32 j=8;j<12;++j) {
            const struct kwin_dll_module *h=r->modules+j;
            if (h->kind!=KWIN_DLL_BUILTIN || h->base!=0x4e134000+(j-8)*4096 ||
                h->image_size!=4096 || !ro(s->owner,h->base,4096)) return false;
        }
    }
    s->guard=g;
    s->process=p;
    s->trio=!moz;
    s->moz=moz && !exe;
    s->exe=exe;
    s->bound=true;
    return true;
}

bool kwin_ff_unwind_bind_trio(struct kwin_ff_unwind *s,struct kwin_process *p,
                             const struct kwin_dll_registry *r,const struct kwin_five_guard *g) {
    return bind_runtime_group(s,p,r,g,false,false);
}
bool kwin_ff_unwind_bind_moz(struct kwin_ff_unwind *s,struct kwin_process *p,
                             const struct kwin_dll_registry *r,const struct kwin_five_guard *g) {
    return bind_runtime_group(s,p,r,g,true,false);
}
bool kwin_ff_unwind_bind_exe(struct kwin_ff_unwind *s,struct kwin_process *p,
                             const struct kwin_dll_registry *r,const struct kwin_five_guard *g) {
    return bind_runtime_group(s,p,r,g,true,true);
}

static bool overlaps_row(const struct ku_function *a,const struct ku_function *b) {
    return a->first<b->limit && b->first<a->limit;
}
/* No JIT execution is enabled by this API. Accept only extra entries for
 * immutable, file-backed, executable gaps in these exact images. An entry
 * cannot replace a static row, authorize another image, supply its own
 * handler, or point outside the authenticated unwind metadata. Keep the
 * original guest address for lookup and a private copy for all decisions. */
static bool add(struct kwin_ff_unwind *s,u64 at,u32 count,u64 base) {
    if (!count || count>KU_ROWS || s->tables>=KU_TABLES || (at&3u) ||
        !ro(s->owner,at,count*PDATA_ROW)) return false;
    u32 idx=0;
    while (idx<KU_IMAGES && s->image[idx].base!=base) ++idx;
    if (idx==KU_IMAGES || !s->image[idx].plan) return false;
    const struct ku_module *m=s->image+idx;
    struct ku_table next={.address=at,.count=count,.module=idx};
    if (!kwin_vm_read(s->owner,next.rows,at,count*PDATA_ROW)) return false;
    u32 end=0;
    for (u32 j=0;j<count;++j) {
        const struct ku_function *f=next.rows+j;
        u32 flags=0;
        if (f->first<end || !inspect_record(m,f,0,&flags) || flags ||
            kd32(m->stage+f->info)!=1 || f->limit-f->first>256 ||
            kwin_five_classify(s->guard,base+f->first)!=KWIN_FIVE_CANDIDATE) return false;
        /* Static leaf metadata only. Don't coalesce neighboring candidate
         * functions, including suppressed or unresolved entry points. */
        for (u32 pos=f->first+16;pos<f->limit;pos+=16)
            if (kwin_five_classify(s->guard,base+pos)!=KWIN_FIVE_NOT_TARGET) return false;
        u32 k=lower(m,f->first);
        if (k<m->count && row(m,k).first<f->limit) return false;
        bool known=false;
        for (u32 r=0;r<m->count;++r)
            if (row(m,r).info==f->info) { known=true; break; }
        if (!known) return false;
        for (u32 i=0;i<s->tables;++i) {
            const struct ku_table *t=s->registered+i;
            if (kdintersects(at,count*PDATA_ROW,t->address,t->count*PDATA_ROW)) return false;
            if (idx==t->module)
                for (u32 a=0;a<t->count;++a) if (overlaps_row(f,t->rows+a)) return false;
        }
        end=f->limit;
    }
    s->registered[s->tables++]=next;
    return true;
}
struct match {
    const struct ku_module *image;
    struct ku_function function;
    u64 pointer;
};
static struct match lookup(const struct kwin_ff_unwind *s,u64 pc) {
    for (u32 i=0;i<KU_IMAGES;++i) {
        const struct ku_module *m=s->image+i;
        if (!m->plan || pc<m->base || pc-m->base>=m->plan->image_size) continue;
        u32 rva=(u32)(pc-m->base),k=lower(m,rva);
        if (k<m->count) {
            struct ku_function f=row(m,k);
            if (rva>=f.first) return (struct match){m,f,m->base+m->pdata+PDATA_ROW*k};
        }
        for (u32 t=0;t<s->tables;++t) {
            const struct ku_table *d=s->registered+t;
            if (d->module!=i) continue;
            for (u32 j=0;j<d->count;++j) {
                struct ku_function f=d->rows[j];
                if (f.first<=rva && rva<f.limit)
                    return (struct match){m,f,d->address+PDATA_ROW*j};
            }
        }
        return (struct match){.image=m};
    }
    return (struct match){0};
}
static bool get(const struct kwin_ff_unwind *s,struct regs *r,const u64 *a) {
    kwin_vm *vm=s->process->vm;
    u64 out=a[1],history=a[2];
    if (!kwin_vm_check(vm,out,8,RW) || (history &&
        (!kwin_vm_check(vm,history,HISTORY_BYTES,RW) ||
         kwin_guest_intersects(vm,out,8,history,HISTORY_BYTES)))) return false;
    struct match result=lookup(s,a[0]);
    u64 base=result.image?result.image->base:0;
    u64 cache[HISTORY_BYTES/8]={0};
    if (result.pointer) {
        struct ku_function got;
        if (!kwin_vm_read(vm,&got,result.pointer,PDATA_ROW) ||
            memcmp(&got,&result.function,PDATA_ROW) || !kwin_vm_check(vm,a[0],1,RX)) return false;
        /* Reinitialize, never trust hint pointers in a guest cache.
         * ARM64 layouts are intentionally not selected in this profile. */
        cache[0]=1;
        cache[1]=base+got.first;
        cache[2]=base+got.limit;
        cache[3]=base;
        cache[4]=result.pointer;
    }
    if (!kwin_vm_write(vm,out,&base,8) ||
        (history && !kwin_vm_write(vm,history,cache,sizeof cache))) return false;
    r->rax=result.pointer;
    return true;
}
/* One-frame virtual unwind for the audited x64 release profile.
 * The guest's image base, function entry and PC must all identify the
 * same row. Read unwind metadata only from immutable supervisor staging.
 * No handlers are invoked and no register frame in the CPU is changed here.
 * https://learn.microsoft.com/en-us/windows/win32/api/winnt/nf-winnt-rtlvirtualunwind
 * https://learn.microsoft.com/en-us/cpp/build/prolog-and-epilog */
struct ku_pointers { u64 xmm[16],gpr[16]; };
struct ku_frame { u64 establisher,handler,data; };
_Static_assert(sizeof(struct ku_ctx)==1232 && sizeof(struct ku_pointers)==256 &&
    __builtin_offsetof(struct ku_ctx,gpr)==120 && __builtin_offsetof(struct ku_ctx,fx)==256,
    "AMD64 CONTEXT and KNONVOLATILE_CONTEXT_POINTERS");
#define KU_SP 4u
#define KU_XMM(c,n) ((c)->fx+160u+16u*(n))
#define KU_CHAIN_LIMIT 32u

static bool stack(const struct kwin_ff_unwind *s,u64 at,u32 bytes) {
    return !(at&7) && at>=s->process->stack_limit && at<s->process->stack_top &&
        bytes<=s->process->stack_top-at && kwin_vm_check(s->owner,at,bytes,RW);
}
static bool slot(const struct kwin_ff_unwind *s,u64 at,void *dest,u32 bytes) {
    return stack(s,at,bytes) && kwin_vm_read(s->owner,dest,at,bytes);
}
static bool pop(const struct kwin_ff_unwind *s,struct ku_ctx *c,u64 *dest,u64 *where) {
    u64 sp=c->gpr[KU_SP];
    if (!slot(s,sp,dest,8)) return false;
    if (where) *where=sp;
    c->gpr[KU_SP]=sp+8;
    return true;
}
static u32 opslots(u32 op) {
    return (op==1 || op==4 || op==8)?2u:1u;
}
static u32 metabytes(const u8 *u) { return 4+2*((u32)(u[2]+1)&~1u); }
static struct ku_function parent_row(const u8 *u) {
    const u8 *p=u+metabytes(u);
    return (struct ku_function){kd32(p),kd32(p+4),kd32(p+8)};
}
static u32 primary_rva(const struct ku_module *m,struct ku_function f) {
    for (u32 j=0;j<KU_CHAIN_LIMIT;++j) {
        const u8 *u=m->stage+f.info;
        if ((u[0]>>3)!=4) return f.first;
        f=parent_row(u);
    }
    return 0;
}
/* Relative tail branches are epilog terminators only when they leave the
 * current routine, including any discontiguous chained fragments. */
static bool external_tail(const struct ku_module *m,struct ku_function f,u32 target) {
    if (!code(m,target,1)) return false;
    u32 k=lower(m,target);
    if (k>=m->count) return true;
    struct ku_function d=row(m,k);
    if (d.first>target) return true;
    u32 a=primary_rva(m,f),b=primary_rva(m,d);
    return a && b && a!=b;
}
struct ku_epilog {
    bool fp;
    u32 base;
    int disp;
    u32 n,drop,regs[16];
};
static bool epilog(const struct ku_module *m,struct ku_function f,u32 pc,
                   const u8 *u,struct ku_epilog *e) {
    /* V2 encodes the exact size of a single final epilog for this release. */
    if ((u[0]&7)==2 && pc<f.limit-u[4]) return false;
    const u8 *p=m->stage+pc;
    u32 n=f.limit-pc,i=0;
    if (n>=4 && p[0]==0x48 && p[1]==0x83 && p[2]==0xc4 && p[3]<128) {
        e->disp=(int)p[3]; i=4;
    } else if (n>=7 && p[0]==0x48 && p[1]==0x81 && p[2]==0xc4 && !(p[6]&128)) {
        e->disp=(int)kd32(p+3); i=7;
    } else if (n>=4 && (p[0]&0xfe)==0x48 && p[1]==0x8d && (p[2]&0x38)==0x20 &&
               (p[2]&7)!=4 && ((p[2]&0xc0)==0x40 || (p[2]&0xc0)==0x80)) {
        e->base=(p[2]&7u)+(p[0]&1u)*8u;
        if (!e->base || (u[3]&15u)!=e->base) return false;
        e->fp=true;
        if ((p[2]&0xc0)==0x40) { e->disp=(int)(signed char)p[3]; i=4; }
        else if (n>=7) { e->disp=(int)kd32(p+3); i=7; }
        else return false;
    }
    while (i<n && e->n<16) {
        u32 ext=0,skip=0;
        if ((p[i]&0xf0)==0x40) { ext=(p[i]&1u)*8u; skip=1; }
        if (n-i<=skip || (p[i+skip]&0xf8)!=0x58) break;
        u32 reg=ext+(p[i+skip]&7u);
        if (reg==KU_SP) return false;
        e->regs[e->n++]=reg;
        i+=skip+1;
    }
    if (i>=n) return false;
    p+=i; n-=i;
    if (p[0]==0xc3 || (n>=2 && p[0]==0xf3 && p[1]==0xc3)) return true;
    if (n>=3 && p[0]==0xc2) { e->drop=kd16(p+1); return true; }
    if (n>=5 && p[0]==0xe9) return external_tail(m,f,pc+i+5u+kd32(p+1));
    if (n>=2 && p[0]==0xeb) {
        u32 delta=p[1]; if (delta>=128) delta-=256;
        return external_tail(m,f,pc+i+2u+delta);
    }
    /* FF /4 indirect with mod=00 (incl. import tail jumps) or REX.W
     * tailcall. No indirect target is ever dereferenced or executed here. */
    if (n>=3 && (p[0]&0xf8)==0x48 && p[1]==0xff && (p[2]&0x38)==0x20)
        return true;
    return n>=2 && p[0]==0xff && (p[1]&0xf8)==0x20;
}
static bool unwind_frame(const struct kwin_ff_unwind *s,const struct match *match,
                         u64 control,u32 type,struct ku_ctx *c,struct ku_frame *out,
                         struct ku_pointers *loc) {
    const struct ku_module *m=match->image;
    struct ku_function f=match->function,guest;
    u64 sp=c->gpr[KU_SP];
    if (!m || !match->pointer || control<m->base || control-m->base<f.first ||
        control-m->base>=f.limit || !kwin_vm_check(s->owner,control,1,RX) ||
        !kwin_vm_read(s->owner,&guest,match->pointer,sizeof guest) ||
        memcmp(&guest,&f,sizeof guest) || !stack(s,sp,8)) return false;
    u32 pc=(u32)(control-m->base),off=pc-f.first;
    const u8 *u=m->stage+f.info;
    bool partial=off<u[1],framed=!partial || (u[0]>>3)==4;
    if (!framed) {
        for (u32 j=(u[0]&7)==2?2u:0u;j<u[2];) {
            const u8 *v=u+4+2*j;
            u32 op=v[1]&15u;
            if (op==3 && off>=v[0]) { framed=true; break; }
            j+=opslots(op);
        }
    }
    u32 fp=u[3]&15u;
    u64 fixed_sp=sp;
    if (fp && framed) {
        u64 reg=c->gpr[fp],delta=u[3]&0xf0u;
        if (reg<delta) return false;
        fixed_sp=reg-delta;
        if (!stack(s,fixed_sp,8)) return false;
    }
    *out=(struct ku_frame){.establisher=fixed_sp};
    struct ku_epilog e={0};
    if (!partial && epilog(m,f,pc,u,&e)) {
        u64 base=e.fp?c->gpr[e.base]:sp;
        if (base<s->process->stack_limit || base>s->process->stack_top) return false;
        u64 next=e.disp<0?base-(u64)(-(long long)e.disp):base+(unsigned)e.disp;
        if (next<sp || !stack(s,next,8)) return false;
        c->gpr[KU_SP]=next;
        for (u32 i=0;i<e.n;++i)
            if (!pop(s,c,&c->gpr[e.regs[i]],&loc->gpr[e.regs[i]])) return false;
        if (!pop(s,c,&c->ip,NULL) || e.drop>s->process->stack_top-c->gpr[KU_SP]) return false;
        c->gpr[KU_SP]+=e.drop;
        return true;
    }
    if (fixed_sp<sp) return false;
    for (u32 depth=0;depth<KU_CHAIN_LIMIT;++depth) {
        u=m->stage+f.info;
        for (u32 j=(u[0]&7)==2?2u:0u;j<u[2];) {
            const u8 *v=u+4+2*j;
            u32 op=v[1]&15u,reg=v[1]>>4;
            j+=opslots(op);
            if (!depth && v[0]>off) continue;
            u64 addr;
            switch (op) {
            case 0:
                if (!pop(s,c,&c->gpr[reg],&loc->gpr[reg])) return false;
                break;
            case 1: case 2:
                addr=c->gpr[KU_SP]+8u*(op==1?(u32)kd16(v+2):reg+1);
                if (!stack(s,addr,8)) return false;
                c->gpr[KU_SP]=addr;
                break;
            case 3:
                if (fixed_sp<c->gpr[KU_SP]) return false;
                c->gpr[KU_SP]=fixed_sp;
                break;
            case 4:
                addr=fixed_sp+8u*kd16(v+2);
                if (!slot(s,addr,&c->gpr[reg],8)) return false;
                loc->gpr[reg]=addr;
                break;
            case 8:
                addr=fixed_sp+16u*kd16(v+2);
                if (!slot(s,addr,KU_XMM(c,reg),16)) return false;
                loc->xmm[reg]=addr;
                break;
            default: return false;
            }
        }
        u32 flags=u[0]>>3;
        if (flags==4) { f=parent_row(u); continue; }
        if (!partial && (flags&type&3u)) {
            u32 pos=f.info+metabytes(u);
            out->handler=m->base+kd32(m->stage+pos);
            out->data=m->base+pos+4;
            if (!kwin_vm_check(s->owner,out->handler,1,RX) || !data(m,pos+4,1)) return false;
        }
        return pop(s,c,&c->ip,NULL);
    }
    return false;
}
static bool virtual_unwind(const struct kwin_ff_unwind *s,struct regs *r,const u64 *a) {
    kwin_vm *vm=s->process->vm;
    u32 type=(u32)a[0];
    if ((type>2 && type!=4) || (a[4]&15)) return false;
    const u32 size[]={sizeof(struct ku_ctx),8,8,sizeof(struct ku_pointers)};
    for (u32 j=0;j<(a[7]?4u:3u);++j) {
        if (!kwin_vm_check(vm,a[4+j],size[j],RW) ||
            kwin_guest_intersects(vm,a[4+j],size[j],r->rsp,72)) return false;
        for (u32 k=0;k<j;++k)
            if (kwin_guest_intersects(vm,a[4+j],size[j],a[4+k],size[k])) return false;
    }
    struct match result=lookup(s,a[2]);
    struct ku_ctx ctx;
    struct ku_frame info;
    struct ku_pointers pointers={0};
    if (!result.image || result.pointer!=a[3] || result.image->base!=a[1] ||
        !kwin_vm_read(vm,&ctx,a[4],sizeof ctx) ||
        (a[7] && !kwin_vm_read(vm,&pointers,a[7],sizeof pointers)) ||
        !unwind_frame(s,&result,a[2],type,&ctx,&info,&pointers)) return false;
    /* Virtual only: ContextRecord is data, never a request to resume at
     * its RIP. The checked VM cannot change between preflight and commit. */
    if (!kwin_vm_write(vm,a[4],&ctx,sizeof ctx) || !kwin_vm_write(vm,a[5],&info.data,8) ||
        !kwin_vm_write(vm,a[6],&info.establisher,8) ||
        (a[7] && !kwin_vm_write(vm,a[7],&pointers,sizeof pointers))) return false;
    r->rax=info.handler;
    return true;
}

/* Capture the caller context, not the supervisor or its C stack. A normal
 * eight-byte KamenOS import thunk has consumed volatile RAX as its selector.
 * The remainder of the integer registers and saved user SIMD data come
 * from the interrupted user frame. Never surface supervisor FX pointers.
 * https://learn.microsoft.com/en-us/windows/win32/api/winnt/nf-winnt-rtlcapturecontext */
/* Registration consumes the authenticated caller PC only. The scheduled
 * profile is not authorized to transfer FX state. It must still match the
 * real user frame, stack, RX address, exact signed import and owner below. */
static bool caller_pc(const struct kwin_ff_unwind *s,const struct regs *r,u64 *pc) {
    return s && r && pc && stack(s,r->rsp,40) && r->vec==0x80 && !r->err &&
        r->cs==0x23 && r->ss==0x1b && (r->rflags&~UINT64_C(0x8d5))==0x202 &&
        kwin_vm_read(s->owner,pc,r->rsp,8) && kwin_vm_check(s->owner,*pc,1,RX);
}
static bool capture(const struct kwin_ff_unwind *s,const struct regs *r,struct ku_ctx *c) {
    u64 pc;
    if (!c || !caller_pc(s,r,&pc)) return false;
    *c=(struct ku_ctx){
        .flags=0x10000fu,.cs=0x23,.ds=0x1b,.es=0x1b,.fs=0x1b,.gs=0x1b,.ss=0x1b,
        .eflags=(u32)r->rflags,
        .gpr={r->rax,r->rcx,r->rdx,r->rbx,r->rsp+8,r->rbp,r->rsi,r->rdi,
              r->r8,r->r9,r->r10,r->r11,r->r12,r->r13,r->r14,r->r15}
    };
    c->ip=pc;
    if (!kwin_enter_snapshot_fx(r,c->fx)) return false;
    c->mxcsr=kd32(c->fx+24);
    return true;
}
static bool capture_user(const struct kwin_ff_unwind *s,const struct regs *r,u64 dest) {
    struct ku_ctx ctx;
    kwin_vm *vm=s->process->vm;
    return !(dest&15) && kwin_vm_check(vm,dest,sizeof ctx,RW) &&
        !kwin_guest_intersects(vm,dest,sizeof ctx,r->rsp,40) && capture(s,r,&ctx) &&
        kwin_vm_write(vm,dest,&ctx,sizeof ctx);
}

/* Synchronous software exception search/unwind for the signed AMD64
 * profile. There is no host SEH/longjmp and no trusted jump to PE code.
 * An actual OS frame-handler dispatch is NOT a generic indirect-call
 * grant: the only possible handler comes from that frame's immutable
 * .xdata metadata. Ordinary CFG suppression is unchanged. Continuations
 * additionally require an exact GuardEHContinuationTable role. Never
 * accept a guest-supplied replacement IP or context from a callback.
 *
 * Unsupported nested/collided unwind, CPU faults, context edits and
 * unwind consolidation stop this restricted profile
 * instead of silently resuming or skipping a handler.
 * https://learn.microsoft.com/en-us/windows/win32/api/errhandlingapi/nf-errhandlingapi-raiseexception
 * https://learn.microsoft.com/en-us/windows/win32/api/winnt/nf-winnt-rtlunwindex
 * https://learn.microsoft.com/en-us/cpp/build/reference/guard-enable-eh-continuation-metadata */
struct ku_transfer {
    u64 ret,shadow[4];
    struct ku_record record;
    u64 align;
    struct ku_ctx original,current;
    struct ku_dispatch dispatch;
    u64 history[HISTORY_BYTES/8];
    u64 pointers[2];
};
#define KU_AT(sp,field) ((sp)+__builtin_offsetof(struct ku_transfer,field))
_Static_assert(sizeof(struct ku_record)==152 && sizeof(struct ku_dispatch)==80 &&
    (KU_AT(8,original)&15u)==0 && (KU_AT(8,current)&15u)==0 &&
    (sizeof(struct ku_transfer)&15u)==0,"AMD64 dispatch ABI");

static bool admitted(const struct kwin_ff_unwind *s,const struct ku_module *m,u64 pc) {
    return s->active && s->ctx && m && m->plan && (!s->leaf || m==s->image+3) &&
        pc>=m->base && pc-m->base<m->plan->image_size && code(m,(u32)(pc-m->base),1) &&
        kwin_vm_check(s->owner,pc,1,RX) && s->active(s->ctx,s->owner,m->base);
}
/* All ordinary signed callers in the five inputs use this direct import
 * form. A lone tail-jump wrapper is not inferred from a fabricated return. */
static bool origin(const struct kwin_ff_unwind *s,u64 pc,u32 op) {
    struct match q=lookup(s,pc);
    const struct ku_module *m=q.image;
    if (!q.pointer || !admitted(s,m,pc) || pc<m->base+6 ||
        !code(m,(u32)(pc-m->base)-6,7)) return false;
    const u8 *p=m->stage+(pc-m->base)-6;
    if (p[0]!=0xff || p[1]!=0x15) return false;
    int64_t d=(int32_t)kd32(p+2);
    u64 where=d<0?pc-(u64)(-d):pc+(u64)d;
    u64 begin=m->base+m->plan->iat_rva,v=0;
    return where>=begin && !(where&7) && m->plan->iat_size>=8 &&
        where-begin<=m->plan->iat_size-8 && ro(s->owner,where,8) &&
        kwin_vm_read(s->owner,&v,where,8) && v==kwin_invoke_address(op) &&
        v==kd64(m->stage+(where-m->base));
}
/* CaptureStackBackTrace is not a request to copy the supervisor's call
 * chain. Start with the return from the immutable guest IAT and walk the
 * *guest* Win64 stack only. Both Firefox and mozglue request 512 frames.
 * A walk can legitimately end early (e.g. at the loader boundary). Never
 * leak a supervisor address, skip an unknown frame or execute a handler.
 * https://learn.microsoft.com/en-us/windows/win32/api/winnt/nf-winnt-rtlcapturestackbacktrace */
#define KU_TRACE_DEPTH 512u
static bool backtrace_user(const struct kwin_ff_unwind *s,struct regs *r,const u64 *a) {
    u64 frames[KU_TRACE_DEPTH],out=a[2],hash=a[3];
    u32 skip=(u32)a[0],want=MIN((u32)a[1],KU_TRACE_DEPTH);
    u32 n=0,digest=0;
    struct ku_ctx ctx;
    struct ku_pointers loc={0};
    kwin_vm *vm=s->process->vm;
    if (!capture(s,r,&ctx) || !origin(s,ctx.ip,KU_BACKTRACE)) return false;
    if ((want && (!kwin_vm_check(vm,out,want*8,RW) ||
         kwin_guest_intersects(vm,out,want*8,r->rsp,40))) ||
        (hash && (!kwin_vm_check(vm,hash,4,RW) ||
         kwin_guest_intersects(vm,hash,4,r->rsp,40) ||
         (want && kwin_guest_intersects(vm,out,want*8,hash,4))))) return false;
    for (u32 step=0;n<want && step<KU_TRACE_DEPTH*2u;++step) {
        u64 pc=ctx.ip,sp=ctx.gpr[KU_SP];
        struct match q=lookup(s,pc);
        if (!admitted(s,q.image,pc) || !stack(s,sp,8)) break;
        if (step>=skip) {
            frames[n++]=pc;
            digest+=(u32)pc;
            if (n==want) break;
        }
        struct ku_frame info={0};
        if (q.pointer) {
            if (!unwind_frame(s,&q,pc,0,&ctx,&info,&loc)) break;
        } else if (!pop(s,&ctx,&ctx.ip,NULL)) break;
        if (ctx.gpr[KU_SP]<=sp || ctx.gpr[KU_SP]>s->process->stack_top) break;
    }
    /* No client output is written until the walk has finished. The hash is
     * defined by captured PCs only, excluding any skipped caller. */
    if ((n && !kwin_vm_write(vm,out,frames,n*8)) ||
        (hash && !kwin_vm_write(vm,hash,&digest,4))) return false;
    r->rax=n;
    return true;
}
/* Register an exception boundary only for the trusted, fixed primary
 * Firefox entry driver. Never treat a null/invalid return as an unhandled
 * exception. Worker and DLL entry points need their own validated roots.
 * entry_sp is the address of the return word pushed by the driver's CALL. */
bool kwin_ff_unwind_boundary(struct kwin_ff_unwind *s,u64 pc,u64 entry_sp) {
    if (!s || !s->bound || !s->process || !s->owner || !s->active || s->terminal ||
        s->leaf || s->duo || s->trio || s->moz || s->event.awaiting || s->root_pc || s->root_sp ||
        !kwin_process_ready(s->process) || (entry_sp&15)!=8 || !stack(s,entry_sp,40) ||
        pc!=KU_MAIN_DRIVER+0x40 || lookup(s,pc).image ||
        !s->image[0].plan || s->image[0].base!=UINT64_C(0x140000000) ||
        s->image[0].plan->entry_rva!=0x3aeb0 ||
        !entry_edge(s->owner,pc,KU_MAIN_DRIVER+4096,s->image[0].base+0x3aeb0)) return false;
    s->root_pc=pc;
    s->root_sp=entry_sp;
    return true;
}
static bool main_boundary(const struct kwin_ff_unwind *s,const struct ku_event *j,u64 pc,u64 sp) {
    if (!s->root_pc || pc!=s->root_pc || sp!=s->root_sp+8) return false;
    /* The only valid outer functions are the signed entry and the
     * startup body to which it tail-jumps after cookie initialization. */
    struct match q=lookup(s,j->dispatch.pc);
    if (!q.pointer || q.image!=s->image) return false;
    u32 start=primary_rva(q.image,q.function);
    if (start!=0x3aeb0 && start!=0x3ad30) return false;
    u64 address;
    const struct ku_module *m=s->image;
    return slot(s,s->root_sp,&address,8) && address==pc && admitted(s,m,m->base+0x3aeb0) &&
        entry_edge(s->owner,pc,KU_MAIN_DRIVER+4096,m->base+0x3aeb0);
}

/* Besides standard FF15 calls, the pinned release has two register
 * calls after a RIP-relative IAT load, and a direct internal call to a
 * tail-import thunk. Accept just those verified forms, not an arbitrary
 * indirect caller or writable pointer. Signed bytes and IAT were matched
 * to sealed immutable VM pages by module(). */
static bool registration_site(const struct kwin_ff_unwind *s,u64 pc,u32 op) {
    if (origin(s,pc,op)) return true;
    struct match q=lookup(s,pc);
    const struct ku_module *m=q.image;
    if (!q.pointer || !admitted(s,m,pc)) return false;
    u32 pos=(u32)(pc-m->base),iat=0;
    if (op==KU_FILTER) {
        static const u8 caller[]={0xe8,0x87,0xfa,0xff,0xff};
        static const u8 thunk[]={0x48,0x8d,0x0d,0x19,0,0,0,0x48,0xff,0x25,0xa2,0x59,3,0};
        if (m!=s->image || pos!=0x3ad19 || !code(m,pos-5,6) ||
            !code(m,0x3a7a0,sizeof thunk) || memcmp(m->stage+pos-5,caller,sizeof caller) ||
            memcmp(m->stage+0x3a7a0,thunk,sizeof thunk)) return false;
        iat=0x70150;
    } else {
        static const u8 add[]={0x48,0x8b,5,0xc0,0x29,8,0,0xb9,1,0,0,0,0xff,0xd0};
        static const u8 remove[]={0x48,0x8b,5,0x65,0x29,8,0,0xff,0xd0};
        bool adding=op==KU_ADD_VEH;
        u32 n=adding?sizeof add:sizeof remove;
        if ((!adding && op!=KU_REMOVE_VEH) || m!=s->image+1 ||
            pos!=(adding?0x27cffu:0x27d5du) || !code(m,pos-n,n+1) ||
            memcmp(m->stage+pos-n,adding?add:remove,n)) return false;
        iat=adding?0xaa6b8:0xaa6c0;
    }
    u64 va=0;
    return iat>=m->plan->iat_rva && m->plan->iat_size>=8 &&
        iat-m->plan->iat_rva<=m->plan->iat_size-8 && ro(s->owner,m->base+iat,8) &&
        kwin_vm_read(s->owner,&va,m->base+iat,8) && va==kd64(m->stage+iat) &&
        va==kwin_invoke_address(op);
}
static bool approved_filter(const struct kwin_ff_unwind *s,u64 handler) {
    return admitted(s,lookup(s,handler).image,handler) &&
        kwin_five_classify(s->guard,handler)==KWIN_FIVE_CANDIDATE;
}
/* All handles are process-private opaque tokens, never supervisor
 * addresses. No token is recycled for this process. On exhaustion Add
 * returns NULL as specified, without replacing an earlier registration.
 * https://learn.microsoft.com/en-us/windows/win32/debug/vectored-exception-handling
 * https://learn.microsoft.com/en-us/windows/win32/api/errhandlingapi/nf-errhandlingapi-setunhandledexceptionfilter */
static bool registrations(struct kwin_ff_unwind *s,struct regs *r,const u64 *a) {
    u64 pc;
    u32 op=(u32)r->rax;
    if (s->nvec>KU_VECTORS || !caller_pc(s,r,&pc) || !registration_site(s,pc,op)) return false;
    if (op==KU_FILTER) {
        if (a[0] && !approved_filter(s,a[0])) return false;
        r->rax=s->filter;
        s->filter=a[0];
        return true;
    }
    if (op==KU_REMOVE_VEH) {
        for (u32 j=0;j<s->nvec;++j) {
            if (s->vectors[j].token!=a[0]) continue;
            for (u32 k=j+1;k<s->nvec;++k) s->vectors[k-1]=s->vectors[k];
            s->vectors[--s->nvec]=(struct ku_vector){0};
            r->rax=1;
            return true;
        }
        r->rax=0;
        return true;
    }
    if (op!=KU_ADD_VEH || !approved_filter(s,a[1])) return false;
    if (s->nvec==KU_VECTORS || s->serial==UINT32_MAX) {
        r->rax=0;
        return true;
    }
    u32 index=(u32)a[0]?0:s->nvec;
    for (u32 k=s->nvec;k>index;--k) s->vectors[k]=s->vectors[k-1];
    ++s->nvec;
    r->rax=UINT64_C(0x5645480000000000)|++s->serial;
    s->vectors[index]=(struct ku_vector){r->rax,a[1]};
    return true;
}

/* Private WER registration directory. The sole allowed out-of-process
 * handler name is from the independently authenticated Mozilla release
 * catalogue (verified 73-file core tree). The DLL is NOT mapped in the
 * browser. Recording a registration is not loading a DLL, running a
 * crash reporter or successfully handling the underlying exception.
 * Terminal failures stay terminal and local; no network, OS registry
 * mutation, guest context dereference, external launch or host callback.
 * https://learn.microsoft.com/en-us/windows/win32/api/werapi/nf-werapi-werregisterruntimeexceptionmodule
 * https://learn.microsoft.com/en-us/windows/win32/api/werapi/nf-werapi-werunregisterruntimeexceptionmodule */
bool kwin_ff_unwind_wer(struct kwin_ff_unwind *s,const u8 sha256[32]) {
    static const u8 identity[]={
        0xdb,0xe6,0x8a,0xa1,0x3d,0xaa,0xd4,0x72,0xf2,0x94,0x62,0xbb,0x69,0xf3,0x29,0x70,
        0xae,0xbe,0x57,0x13,0xbb,0x83,0x04,0xb7,0x4c,0x5b,0x6e,0x26,0x34,0xa3,0xf3,0xc1
    };
    if (!s || !s->bound || !s->process || !s->owner || !s->active || s->terminal ||
        s->leaf || s->duo || s->trio || s->event.awaiting || s->wer.allowed || !sha256 ||
        !kwin_process_ready(s->process) || !s->image[1].plan ||
        s->image[1].base!=UINT64_C(0x180000000) ||
        memcmp(sha256,identity,sizeof identity)) return false;
    s->wer.allowed=true;
    return true;
}
static bool report_site(const struct kwin_ff_unwind *s,u64 pc,bool add) {
    const struct ku_module *m=s->image+1;
    u32 site=add?0x26145u:0x261c1u;
    u32 stub=add?0x92b40u:0x92b50u;
    u32 iat=add?0xaab38u:0xaab40u;
    u64 va=0;
    if (!admitted(s,m,pc) || pc!=m->base+site || !lookup(s,pc).pointer ||
        !code(m,site-5,6) || !code(m,stub,6) || iat<m->plan->iat_rva ||
        m->plan->iat_size<8 || iat-m->plan->iat_rva>m->plan->iat_size-8) return false;
    const u8 *p=m->stage;
    return p[site-5]==0xe8 && kd32(p+site-4)==stub-site && p[stub]==0xff &&
        p[stub+1]==0x25 && kd32(p+stub+2)==iat-stub-6 && ro(s->owner,m->base+iat,8) &&
        kwin_vm_read(s->owner,&va,m->base+iat,8) && va==kd64(p+iat) &&
        va==kwin_invoke_address(add?KU_WER_ADD:KU_WER_REMOVE);
}
#define KU_WER_NOT_FOUND UINT32_C(0x80070490)
#define KU_WER_INVALID_STATE UINT32_C(0x8007139f)
#define KU_WER_FULL UINT32_C(0x8007007a)
static bool report_module(struct kwin_ff_unwind *s,struct regs *r,const u64 *a) {
    struct ku_ctx ctx;
    struct ku_wer *w=&s->wer;
    bool add=r->rax==KU_WER_ADD;
    if (w->count>KU_WER_LIMIT || !capture(s,r,&ctx) || !report_site(s,ctx.ip,add)) return false;
    if (!a[0]) { r->rax=0x80070057u; return true; }
    /* Reject aliases, relative paths, traversal, suffixes and arbitrary
     * Unicode. Only ASCII case folding of this exact absolute DOS name. */
    const char expected[]="c:\\mozilla\\mozwer.dll";
    for (u32 j=0;j<sizeof expected;++j) {
        u16 ch=0;
        if (a[0]>=KWIN_VM_END || !kwin_vm_read(s->owner,&ch,a[0]+2*j,2)) return false;
        if (ch>='A' && ch<='Z') ch+=32;
        if (ch!=(u16)expected[j]) {
            r->rax=add?0x80070005u:KU_WER_NOT_FOUND;
            return true;
        }
    }
    if (!w->allowed) {
        r->rax=add?KU_WER_INVALID_STATE:KU_WER_NOT_FOUND;
        return true;
    }
    for (u32 i=0;i<w->count;++i) {
        if (w->contexts[i]!=a[1]) continue;
        if (!add) {
            for (u32 j=i+1;j<w->count;++j) w->contexts[j-1]=w->contexts[j];
            w->contexts[--w->count]=0;
        }
        /* At most one registration for an exact (module,context) pair. */
        r->rax=0;
        return true;
    }
    if (!add) { r->rax=KU_WER_NOT_FOUND; return true; }
    if (w->count==KU_WER_LIMIT) { r->rax=KU_WER_FULL; return true; }
    w->contexts[w->count++]=a[1];
    r->rax=0;
    return true;
}

static bool continuation(const struct kwin_ff_unwind *s,const struct match *src,u64 pc) {
    const struct ku_module *m=src->image;
    struct match dest=lookup(s,pc);
    if (!dest.pointer || !src->pointer || m!=dest.image || !admitted(s,m,pc) ||
        m<s->image+2 || m>=s->image+KU_IMAGES) return false;
    u32 primary=primary_rva(m,src->function);
    if (!primary || primary_rva(m,dest.function)!=primary) return false;
    const struct kwin_crt_guard *cfg=s->guard->crt+(m-s->image-2);
    if (cfg->base!=m->base || cfg->guard_flags!=0x10417500u || !cfg->eh_count ||
        cfg->eh_count>145 || !data(m,cfg->directory_rva,280)) return false;
    const u8 *ld=m->stage+cfg->directory_rva;
    u64 va=kd64(ld+264);
    if (kd64(ld+272)!=cfg->eh_count || va<m->base || va-m->base>=m->plan->image_size ||
        !data(m,(u32)(va-m->base),5*cfg->eh_count) || !ro(s->owner,va,5*cfg->eh_count))
        return false;
    const u8 *table=m->stage+(va-m->base);
    for (u32 j=0;j<cfg->eh_count;++j)
        if (kd32(table+j*5)==pc-m->base && !table[j*5+4]) return true;
    return false;
}
static bool driver_return(const struct kwin_ff_unwind *s,u64 pc) {
    if (s->exe && (pc==KU_MAIN_DRIVER+0x140 || pc==KU_MAIN_DRIVER+0x190)) {
        const u32 i=pc==KU_MAIN_DRIVER+0x190;
        return s->active && s->active(s->ctx,s->owner,KU_MAIN_BASE) &&
            entry_edge(s->owner,pc,KU_MAIN_DRIVER+4104+8*i,KU_MAIN_BASE+(i?0x38120:0x34a80));
    }
    if (s->moz || s->exe) {
        if (!s->active || pc<KU_QUAD_DRIVER+0x40 || pc>KU_QUAD_DRIVER+0x180 ||
            (pc-KU_QUAD_DRIVER-0x40)%0x50) return false;
        u32 i=(u32)(pc-KU_QUAD_DRIVER-0x40)/0x50;
        const struct ku_module *m=s->image+(i>=3?1:i==2?2:3+i);
        return m->plan && s->active(s->ctx,s->owner,m->base) &&
            entry_edge(s->owner,pc,KU_QUAD_DRIVER+4096+8*i,
                       m->base+(i==3?0x52090:m->plan->entry_rva));
    }
    if (s->trio) {
        if (!s->active || (pc!=KU_TRIO_DRIVER+0x40 && pc!=KU_TRIO_DRIVER+0x90 &&
            pc!=KU_TRIO_DRIVER+0xe0)) return false;
        u32 i=(u32)(pc-KU_TRIO_DRIVER-0x40)/0x50;
        const struct ku_module *m=s->image+(i==2?2:3+i);
        return m->plan && s->active(s->ctx,s->owner,m->base) &&
            entry_edge(s->owner,pc,KU_TRIO_DRIVER+4096+8*i,m->base+m->plan->entry_rva);
    }
    if (s->duo) {
        if ((pc!=KFP_RETURN0 && pc!=KFP_RETURN1) || !s->active) return false;
        u32 i=pc==KFP_RETURN1;
        u64 slot=KFP_DRIVER+4096+8*i,va=0;
        const struct ku_module *m=s->image+3+i;
        u8 call[6];
        return s->active(s->ctx,s->owner,m->base) && kwin_vm_check(s->owner,pc-6,7,RX) &&
            kwin_vm_read(s->owner,call,pc-6,6) && call[0]==0xff && call[1]==0x15 &&
            kd32(call+2)==slot-pc && ro(s->owner,slot,8) && kwin_vm_read(s->owner,&va,slot,8) &&
            va==m->base+m->plan->entry_rva;
    }
    if (!s->leaf || pc!=KU_LEAF_END || !s->active ||
        !s->active(s->ctx,s->owner,s->image[3].base)) return false;
    const u8 call[]={0xff,0x15,0xc0,0x0f,0,0};
    u8 actual[6];
    u64 slot=UINT64_C(0x6000b000),va=0;
    return kwin_vm_check(s->owner,pc-6,7,RX) && kwin_vm_read(s->owner,actual,pc-6,6) &&
        !memcmp(actual,call,6) && ro(s->owner,slot,8) && kwin_vm_read(s->owner,&va,slot,8) &&
        va==s->image[3].base+s->image[3].plan->entry_rva;
}
static bool terminal(struct kwin_ff_unwind *s,struct regs *r,u32 code,bool exception) {
    if (!eh_gates(s->owner)) return false;
    if (s->wer.allowed && s->wer.count && exception) {
        s->wer.pending=true;
        s->wer.status=code;
    }
    s->terminal=true;
    s->status=code;
    memset(&s->event,0,sizeof s->event);
    r->rbx=code;
    r->rip=KU_EXIT;
    return true;
}
static bool resume(struct kwin_ff_unwind *s,struct regs *r,const struct ku_ctx *c) {
    if (!kwin_vm_check(s->owner,c->ip,1,RX) || !stack(s,c->gpr[KU_SP],8) ||
        c->cs!=0x23 || c->ss!=0x1b || (c->eflags&~0x8d5u)!=0x202 ||
        !kwin_enter_restore_xmm(r,c->fx+160)) return false;
    /* Only the privately captured user flags and unprivileged general
     * registers may be resumed. Never copy a guest context onto the ISR. */
    r->rax=c->gpr[0]; r->rcx=c->gpr[1]; r->rdx=c->gpr[2]; r->rbx=c->gpr[3];
    r->rsp=c->gpr[4]; r->rbp=c->gpr[5]; r->rsi=c->gpr[6]; r->rdi=c->gpr[7];
    r->r8=c->gpr[8]; r->r9=c->gpr[9]; r->r10=c->gpr[10]; r->r11=c->gpr[11];
    r->r12=c->gpr[12]; r->r13=c->gpr[13]; r->r14=c->gpr[14]; r->r15=c->gpr[15];
    r->rip=c->ip;
    r->rflags=c->eflags;
    memset(&s->event,0,sizeof s->event);
    return true;
}
static void history(const struct match *m,u64 *h) {
    memset(h,0,HISTORY_BYTES);
    h[0]=1;
    h[1]=m->image->base+m->function.first;
    h[2]=m->image->base+m->function.limit;
    h[3]=m->image->base;
    h[4]=m->pointer;
}
static bool arrive(struct kwin_ff_unwind *s,struct regs *r,struct ku_event *j) {
    kwin_vm *vm=s->process->vm;
    struct match q=lookup(s,j->current.ip);
    if (!j->frame || j->raising || !j->target || j->dispatch.establisher!=j->frame ||
        !continuation(s,&q,j->ip)) return false;
    struct ku_ctx final=j->current;
    final.ip=j->ip;
    final.gpr[0]=j->value;
    final.gpr[KU_SP]=j->frame;
    u64 cache[HISTORY_BYTES/8];
    history(&q,cache);
    if ((j->context && !kwin_vm_write(vm,j->context,&final,sizeof final)) ||
        (j->history && !kwin_vm_write(vm,j->history,cache,sizeof cache))) return false;
    return resume(s,r,&final);
}
static bool present(struct kwin_ff_unwind *s,struct regs *r,struct ku_event *j,
                    const struct match *q) {
    if (!admitted(s,q->image,j->dispatch.handler) || !eh_gates(s->owner) ||
        j->stack<sizeof(struct ku_transfer)) return false;
    u64 sp=j->stack-sizeof(struct ku_transfer);
    if ((sp&15)!=8 || !stack(s,sp,sizeof(struct ku_transfer))) return false;
    struct ku_transfer t={.ret=KU_RETURN,.record=j->record,.original=j->original,
                          .current=j->current,.dispatch=j->dispatch};
    if (!j->raising) t.record.flags|=2u|(!j->frame?4u:0u)|(j->target?32u:0u);
    t.dispatch.context=KU_AT(sp,current);
    t.dispatch.history=KU_AT(sp,history);
    history(q,t.history);
    if (!kwin_vm_write(s->process->vm,sp,&t,sizeof t)) return false;
    j->callback=sp;
    j->awaiting=true;
    s->event=*j;
    /* This is a return to checked CPL3, never a kernel call through a PE
     * address. Language handlers must return through the private RX gate. */
    r->rcx=KU_AT(sp,record);
    r->rdx=j->dispatch.establisher;
    r->r8=j->raising?KU_AT(sp,original):KU_AT(sp,current);
    r->r9=KU_AT(sp,dispatch);
    r->rsp=sp;
    r->rip=j->dispatch.handler;
    return true;
}
/* First-chance vectored handlers and the last-chance process filter take
 * EXCEPTION_POINTERS, not the four-register language-handler ABI. They
 * never receive control for a guessed root or an unsupported CPU fault. */
static bool registered_call(struct kwin_ff_unwind *s,struct regs *r,struct ku_event *j,
                            u64 target,enum ku_phase phase) {
    if (!j->raising || j->frame || j->target || j->awaiting || !approved_filter(s,target) ||
        !eh_gates(s->owner) || j->stack<sizeof(struct ku_transfer)) return false;
    u64 sp=j->stack-sizeof(struct ku_transfer);
    if ((sp&15)!=8 || !stack(s,sp,sizeof(struct ku_transfer))) return false;
    struct ku_transfer t={.ret=KU_RETURN,.record=j->record,.original=j->original,
                          .pointers={KU_AT(sp,record),KU_AT(sp,original)}};
    if (!kwin_vm_write(s->process->vm,sp,&t,sizeof t)) return false;
    j->phase=phase;
    j->dispatch=(struct ku_dispatch){.base=lookup(s,target).image->base,.handler=target};
    j->callback=sp;
    j->awaiting=true;
    s->event=*j;
    r->rcx=KU_AT(sp,pointers);
    r->rdx=r->r8=r->r9=0;
    r->rsp=sp;
    r->rip=target;
    return true;
}
static bool search(struct kwin_ff_unwind *s,struct regs *r,struct ku_event *j) {
    struct ku_pointers loc={0};
    while (j->steps++<KU_MAX_FRAMES) {
        u64 pc=j->current.ip,sp=j->current.gpr[KU_SP];
        if (main_boundary(s,j,pc,sp)) {
            if (j->frame) return false;
            if (j->raising && s->filter)
                return registered_call(s,r,j,s->filter,KU_TOP_PHASE);
            return terminal(s,r,j->record.code,j->raising);
        }
        if (driver_return(s,pc))
            return !j->frame && terminal(s,r,j->record.code,j->raising);
        struct match q=lookup(s,pc);
        if (!admitted(s,q.image,pc)) return false;
        j->next=j->current;
        struct ku_frame info={.establisher=sp};
        if (q.pointer) {
            if (!unwind_frame(s,&q,pc,j->raising?1u:2u,&j->next,&info,&loc)) return false;
        } else if (!pop(s,&j->next,&j->next.ip,NULL)) return false;
        if (j->next.gpr[KU_SP]<=sp || j->next.gpr[KU_SP]>s->process->stack_top ||
            info.establisher<sp || info.establisher>=j->next.gpr[KU_SP] ||
            (j->frame && info.establisher>j->frame)) return false;
        j->target=j->frame && j->frame==info.establisher;
        if (j->target && !continuation(s,&q,j->ip)) return false;
        j->dispatch=(struct ku_dispatch){
            .pc=pc,.base=q.image->base,.function=q.pointer,.establisher=info.establisher,
            .target_ip=j->ip,.handler=info.handler,.data=info.data
        };
        if (info.handler) return present(s,r,j,&q);
        if (j->target) return arrive(s,r,j);
        j->current=j->next;
    }
    return false;
}
static bool next_vector(struct kwin_ff_unwind *s,struct regs *r,struct ku_event *j) {
    if (s->nvec>KU_VECTORS || j->nvec>KU_VECTORS || j->cursor>j->nvec) return false;
    /* Snapshot identities, not handler addresses. Registrations removed
     * during this dispatch disappear; new ones begin at the next event. */
    while (j->cursor<j->nvec) {
        u64 id=j->pending[j->cursor++];
        for (u32 i=0;i<s->nvec;++i) {
            if (s->vectors[i].token==id)
                return registered_call(s,r,j,s->vectors[i].handler,KU_VECTOR_PHASE);
        }
    }
    j->phase=KU_FRAME_PHASE;
    j->dispatch=(struct ku_dispatch){0};
    return search(s,r,j);
}
static bool registered_return(struct kwin_ff_unwind *s,struct regs *r,struct ku_event *j) {
    struct ku_ctx provided;
    struct ku_record record;
    const u64 sp=j->callback;
    u64 refs[2];
    if (!j->raising || j->frame || j->target || r->rcx>UINT32_MAX ||
        !approved_filter(s,j->dispatch.handler) ||
        !slot(s,KU_AT(sp,pointers),refs,sizeof refs) ||
        refs[0]!=KU_AT(sp,record) || refs[1]!=KU_AT(sp,original) ||
        !slot(s,refs[0],&record,sizeof record) || memcmp(&record,&j->record,sizeof record) ||
        !slot(s,refs[1],&provided,sizeof provided) || memcmp(&provided,&j->original,sizeof provided) ||
        !origin(s,j->original.ip,j->breakpoint?KU_BREAK:KU_RAISE)) return false;
    /* EXCEPTION_CONTINUE_EXECUTION is LONG(-1), *not* the language
     * handler's ExceptionContinueExecution disposition, whose value is 0.
     * Only the original validated register snapshot can be resumed. */
    if ((u32)r->rcx==UINT32_MAX) {
        if (j->record.flags&1u) return terminal(s,r,0xc0000025u,true);
        return resume(s,r,&j->original);
    }
    if (j->phase==KU_TOP_PHASE)
        return r->rcx<=1 && terminal(s,r,j->record.code,true);
    if (j->phase!=KU_VECTOR_PHASE || r->rcx) return false;
    return next_vector(s,r,j);
}
static bool handler_return(struct kwin_ff_unwind *s,struct regs *r) {
    struct ku_event j=s->event;
    if (!j.awaiting || !s->active || r->vec!=0x80 || r->err || r->ss!=0x1b ||
        (r->rflags&~UINT64_C(0x8d5))!=0x202 || !eh_gates(s->owner) ||
        r->rip!=KU_RETURN+sizeof return_code-2 || r->rsp!=j.callback+8 ||
        !s->active(s->ctx,s->owner,j.dispatch.base)) return false;
    j.awaiting=false;
    if (j.phase!=KU_FRAME_PHASE) return registered_return(s,r,&j);
    if (r->rcx==0 && j.raising) {
        if (j.record.flags&1u) return terminal(s,r,0xc0000025u,true);
        struct ku_ctx supplied;
        if (!kwin_vm_read(s->owner,&supplied,KU_AT(j.callback,original),sizeof supplied) ||
            memcmp(&supplied,&j.original,sizeof supplied) ||
            !origin(s,j.original.ip,j.breakpoint?KU_BREAK:KU_RAISE)) return false;
        return resume(s,r,&j.original);
    }
    /* No forged nested or collided disposition is ever accepted. */
    if (r->rcx!=1) return false;
    if (j.target) return arrive(s,r,&j);
    j.current=j.next;
    return search(s,r,&j);
}
/* The standard C-specific language handler can transfer from search to
 * target unwind. Require the exact pending handler and direct callsite,
 * restoring its suspended search origin, not user-supplied context bytes. */
static bool from_handler(const struct kwin_ff_unwind *s,const struct ku_ctx *c,
                         const u64 *a) {
    const struct ku_event *j=&s->event;
    struct match q=lookup(s,c->ip);
    struct ku_frame info;
    struct ku_pointers loc={0};
    struct ku_ctx test=*c;
    bool actor=j->dispatch.handler==KFR_BASE+0x1a920;
    if ((s->duo || s->trio || s->moz || s->exe) && j->dispatch.handler==KFP_BASE+0x4cab) {
        u64 dest=0;
        actor=s->active && s->active(s->ctx,s->owner,KFP_BASE) &&
            ro(s->owner,KFP_BASE+0x5098,8) &&
            kwin_vm_read(s->owner,&dest,KFP_BASE+0x5098,8) && dest==KFR_BASE+0x1a920;
    }
    if ((s->trio || s->moz || s->exe) && j->dispatch.handler==KU_CPP_BASE+0x609aa) {
        u64 dest=0;
        actor=s->active && s->active(s->ctx,s->owner,KU_CPP_BASE) &&
            ro(s->owner,KU_CPP_BASE+0x63268,8) &&
            kwin_vm_read(s->owner,&dest,KU_CPP_BASE+0x63268,8) && dest==KFR_BASE+0x1a920;
    }
    if ((s->moz || s->exe) && j->dispatch.handler==KU_MOZ_BASE+0x92b60) {
        u64 dest=0;
        actor=s->active && s->active(s->ctx,s->owner,KU_MOZ_BASE) &&
            ro(s->owner,KU_MOZ_BASE+0xaab50,8) &&
            kwin_vm_read(s->owner,&dest,KU_MOZ_BASE+0xaab50,8) && dest==KFR_BASE+0x1a920;
    }
    if (s->exe && j->dispatch.handler==KU_MAIN_BASE+0x61f20) {
        u64 dest=0;
        actor=s->active && s->active(s->ctx,s->owner,KU_MAIN_BASE) &&
            ro(s->owner,KU_MAIN_BASE+0x70208,8) &&
            kwin_vm_read(s->owner,&dest,KU_MAIN_BASE+0x70208,8) && dest==KFR_BASE+0x1a920;
    }
    return actor && j->phase==KU_FRAME_PHASE && j->raising && j->awaiting && q.pointer && q.image==s->image+3 &&
        c->ip==q.image->base+0x1aa36 &&
        a[0]==j->dispatch.establisher && a[2]==KU_AT(j->callback,record) &&
        a[4]==KU_AT(j->callback,current) && a[5]==KU_AT(j->callback,history) &&
        unwind_frame(s,&q,c->ip,0,&test,&info,&loc) && test.ip==KU_RETURN &&
        test.gpr[KU_SP]==j->callback+8;
}
static bool begin_event(struct kwin_ff_unwind *s,struct regs *r,const u64 *a) {
    struct ku_event j={0};
    kwin_vm *vm=s->process->vm;
    bool nested=s->event.awaiting;
    if (!s->ctx || !s->active || !capture(s,r,&j.original) ||
        !origin(s,j.original.ip,(u32)r->rax)) return false;
    j.stack=r->rsp;
    j.breakpoint=r->rax==KU_BREAK;
    j.raising=j.breakpoint || r->rax==KU_RAISE;
    if (j.breakpoint) {
        /* No debugger is attached to this private KamenOS process.
         * Raise a genuine guest software breakpoint through the usual
         * dispatcher. Never execute an INT3 on the supervisor or silently
         * return from DebugBreak. The exception site is the RX guest
         * service instruction and the validated caller is the resume PC.
         * https://learn.microsoft.com/en-us/windows/win32/api/debugapi/nf-debugapi-debugbreak */
        if (nested) return false;
        j.record=(struct ku_record){.code=0x80000003u,.pc=r->rip-2};
    } else if (j.raising) {
        if (nested || (u32)a[1]>1 || (a[3] && (u32)a[2]>15)) return false;
        j.record=(struct ku_record){.code=(u32)a[0],.flags=(u32)a[1],
            .pc=j.original.ip,.n=a[3]?(u32)a[2]:0};
        if (j.record.n && !kwin_vm_read(vm,j.record.args,a[3],8u*j.record.n)) return false;
    } else {
        j.frame=a[0]; j.ip=a[0]?a[1]:0; j.value=a[3];
        if (r->rax==KU_UNWIND_EX) {
            j.context=a[4]; j.history=a[5];
            if ((j.context&15) || !kwin_vm_check(vm,j.context,sizeof(struct ku_ctx),RW) ||
                kwin_guest_intersects(vm,j.context,sizeof(struct ku_ctx),r->rsp,56) ||
                (j.history && (!kwin_vm_check(vm,j.history,HISTORY_BYTES,RW) ||
                 kwin_guest_intersects(vm,j.context,sizeof(struct ku_ctx),j.history,HISTORY_BYTES) ||
                 kwin_guest_intersects(vm,j.history,HISTORY_BYTES,r->rsp,56)))) return false;
        }
        if (nested) {
            if (r->rax!=KU_UNWIND_EX || !from_handler(s,&j.original,a)) return false;
            j.original=s->event.original;
            j.stack=s->event.stack;
            j.record=s->event.record;
        } else if (a[2]) {
            if (!kwin_vm_read(vm,&j.record,a[2],sizeof j.record) || j.record.n>15 ||
                j.record.nested || j.record.flags>1u || j.record.code==0x80000029u) return false;
        } else j.record=(struct ku_record){.code=0xc0000027u,.pc=j.original.ip};
        if (j.frame && (!stack(s,j.frame,8) || j.frame<j.original.gpr[KU_SP] ||
            !kwin_vm_check(vm,j.ip,1,RX))) return false;
    }
    j.current=j.original;
    if (j.raising) {
        if (s->nvec>KU_VECTORS) return false;
        j.nvec=s->nvec;
        for (u32 i=0;i<j.nvec;++i) j.pending[i]=s->vectors[i].token;
        return next_vector(s,r,&j);
    }
    return search(s,r,&j);
}

bool kwin_ff_unwind_call(struct kwin_ff_unwind *s,struct kwin_process *p,struct regs *r) {
    u64 args[12];
    if (!s || !s->bound || !p || p!=s->process || p->vm!=s->owner ||
        !kwin_process_ready(p) || !r || r->cs!=0x23 || !kwin_ff_unwind_op(r->rax) ||
        s->terminal) return false;
    if (p->active) {
        /* Only the primary, actively executing, authenticated five-image
         * profile may register this filter. No secondary stack/context
         * operations or language-handler callbacks are enabled here.
         * live_image also checks the actual CR3, user GS and relay. */
        const struct kwin_thread_view *t=p->active;
        if (r->rax!=KU_FILTER || s->event.awaiting || !s->ctx || !s->active ||
            !s->image[0].plan || s->image[0].base!=KU_MAIN_BASE || p->image_base!=KU_MAIN_BASE ||
            t->tid!=p->tid || t->teb!=p->layout.teb || t->stack_limit!=p->stack_limit ||
            t->stack_top!=p->stack_top || !s->active(s->ctx,s->owner,KU_MAIN_BASE)) return false;
    }
    if (r->rax==KU_RESUME && r->rip==KU_RETURN+sizeof return_code-2) return handler_return(s,r);
    u32 count=r->rax==KU_VIRTUAL?8u:r->rax==KU_UNWIND_EX?6u:4u;
    if (!kwin_invoke_args(p->vm,r,count,args)) return false;
    if (r->rax==KU_BREAK || (r->rax>=KU_UNWIND_EX && r->rax<=KU_RAISE))
        return begin_event(s,r,args);
    if (r->rax==KU_WER_ADD || r->rax==KU_WER_REMOVE) return report_module(s,r,args);
    if (r->rax>=KU_ADD_VEH && r->rax<=KU_FILTER) return registrations(s,r,args);
    if (r->rax==KU_BACKTRACE) return backtrace_user(s,r,args);
    if (r->rax==KU_CAPTURE) return capture_user(s,r,args[0]);
    if (r->rax==KU_VIRTUAL) return virtual_unwind(s,r,args);
    if (r->rax==KU_LOOKUP) return get(s,r,args);
    if (r->rax!=KU_ADD) return false;
    r->rax=add(s,args[0],(u32)args[1],args[2]);
    return true;
}
