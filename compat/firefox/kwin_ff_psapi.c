/* https://learn.microsoft.com/windows/win32/api/psapi/nf-psapi-enumprocessmodules
 * Current process only. KamenOS currently has one static trusted module set
 * per private process; if it acquires dynamic mapping and unload, switch all
 * inventory users to a synchronized, kernel-owned live snapshot together.
 * The current handle broker knows events and files, not process handles. */
#include "kwin_ff_psapi.h"

enum { PS_BAD_HANDLE=6, PS_INVALID_PARAMETER=87, PS_SMALL=122, PS_NOACCESS=998 };
#define PS_ITEM(name,id,count) {#name,id},
static const struct { const char *name; u32 op; } services[]={
    KWIN_FF_PSAPI_APIS(PS_ITEM)
};
#undef PS_ITEM

bool kwin_ff_psapi_op(u64 op) {
    return op>=KFPS_K32EnumProcessModules && op<=KFPS_IsWow64Process;
}

bool kwin_ff_psapi_open(struct kwin_ff_psapi *s,struct kwin_dll_registry *reg,
                        const kwin_vm *vm) {
    if (!s || s->owner || s->registry || !vm || kwin_vm_cr3(vm) || !reg ||
        !reg->count || reg->count>KWIN_DLL_MAX_MODULES || reg->failed || reg->linked ||
        reg->modules[0].kind!=KWIN_DLL_MAIN) return false;
    const struct kwin_dll_module *host=kwin_dll_find(reg,"kernel32.dll");
    if (!host || host->kind!=KWIN_DLL_BUILTIN || host->image_size<KWIN_THUNK_LEN) return false;
    for (u32 j=0;j<ARRAY_LEN(services);j++) {
        const u32 op=services[j].op;
        const u64 va=kwin_invoke_address(op);
        const u8 expected[KWIN_THUNK_LEN]={0xb8,(u8)op,(u8)(op>>8),0,0,0xcd,0x80,0xc3};
        u8 bytes[KWIN_THUNK_LEN];
        if (!va || va<host->base || va-host->base>host->image_size-sizeof bytes ||
            !kwin_vm_check(vm,va,sizeof bytes,KWIN_VM_R|KWIN_VM_X) ||
            kwin_vm_check(vm,va,sizeof bytes,KWIN_VM_W) ||
            !kwin_vm_read(vm,bytes,va,sizeof bytes) || memcmp(bytes,expected,sizeof bytes))
            return false;
    }
    s->owner=vm;
    s->registry=reg;
    return true;
}

u64 kwin_ff_psapi_import(const struct kwin_ff_psapi *s,const char *dll,
                          const char *name,u16 ordinal) {
    if (!s || !s->owner || !s->registry || s->registry->failed || !dll || !name || ordinal)
        return 0;
    /* Only the exact contract in mozglue. Other versioned API sets do
     * not inherit the entire Kernel32 export surface. */
    if (!strcasecmp(dll,"api-ms-win-core-psapi-l1-1-0.dll"))
        return !strcmp(name,"K32EnumProcessModules") ?
               kwin_invoke_address(KFPS_K32EnumProcessModules) : 0;
    if (strcasecmp(dll,"kernel32.dll")) return 0;
    for (u32 i=0;i<ARRAY_LEN(services);i++)
        if (!strcmp(name,services[i].name)) return kwin_invoke_address(services[i].op);
    return 0;
}

static bool fail(struct kwin_process *p,struct regs *r,u32 error) {
    r->rax=0;
    return kwin_process_write_error(p,error);
}

struct inventory {
    const struct kwin_dll_module *loaded[KWIN_DLL_MAX_MODULES];
    u32 count;
};

/* The startup packer retains a private, immutable copy of the exact load
 * order. Never read a LIST_ENTRY, path or size from a guest-modified PEB.
 * Cross-check each record against a distinct, genuinely mapped registry
 * entry, including the built-in virtual Kernel32 service bridge. */
static bool inventory(const struct kwin_ff_psapi *s,const struct kwin_process *p,
                      struct inventory *out) {
    enum { LDR_HEADER=0x58, LDR_ENTRY=0x120 };
    const struct kwin_startup_layout *l=&p->layout;
    struct kwin_dll_registry *reg=s->registry;
    if (!reg->linked || reg->failed || !reg->count || reg->count>KWIN_DLL_MAX_MODULES ||
        reg->modules[0].kind!=KWIN_DLL_MAIN || reg->modules[0].base!=p->image_base ||
        !p->snapshot || l->module_count!=reg->count || l->ldr<l->teb ||
        l->ldr-l->teb>l->bytes || l->bytes>KWIN_STARTUP_MAX_BYTES ||
        LDR_HEADER+l->module_count*LDR_ENTRY>l->bytes-(l->ldr-l->teb)) return false;
    const u8 *record=p->snapshot+(l->ldr-l->teb)+LDR_HEADER;
    u32 visited=0;
    for (u32 i=0;i<l->module_count;i++,record+=LDR_ENTRY) {
        u64 base,entry,path;
        u32 size;
        u16 length;
        memcpy(&base,record+0x30,sizeof base);
        memcpy(&entry,record+0x38,sizeof entry);
        memcpy(&size,record+0x40,sizeof size);
        memcpy(&length,record+0x48,sizeof length);
        memcpy(&path,record+0x50,sizeof path);
        const struct kwin_dll_module *m=kwin_dll_by_address(reg,base,false);
        if (!m || (i==0)!=(m->kind==KWIN_DLL_MAIN) || m->image_size!=size || !size ||
            m->entry_rva>=size || entry!=(m->entry_rva?m->base+m->entry_rva:0) ||
            !kwin_vm_check(p->vm,base,1,KWIN_VM_R) || kwin_vm_check(p->vm,base,1,KWIN_VM_W) ||
            (entry && !kwin_vm_check(p->vm,entry,1,KWIN_VM_R|KWIN_VM_X))) return false;
        const u32 bit=UINT32_C(1)<<(u32)(m-reg->modules);
        if (visited&bit) return false;
        visited|=bit;
        if (m->kind==KWIN_DLL_BUILTIN && !kwin_vm_check(p->vm,base,size,KWIN_VM_R|KWIN_VM_X))
            return false;
        if (m->kind==KWIN_DLL_PRIVATE && (!m->plan || !m->image ||
            m->plan->image_size!=size || m->plan->entry_rva!=m->entry_rva)) return false;
        if (!length || (length&1u) || length>=2u*KWIN_DLL_MAX_PATH ||
            path<l->teb || path-l->teb>l->bytes || length+2u>l->bytes-(path-l->teb)) return false;
        const u8 *wide=p->snapshot+(path-l->teb);
        for (u32 j=0;j<length/2u;j++)
            if (!m->path[j] || wide[j*2u]!=(u8)m->path[j] || wide[j*2u+1u]) return false;
        if (m->path[length/2u] || wide[length] || wide[length+1u]) return false;
        out->loaded[i]=m;
    }
    out->count=l->module_count;
    return true;
}

static bool enumerate(struct kwin_process *p,struct regs *r,const struct inventory *v,
                      u64 dst,u32 cap,u64 needed_out) {
    const u32 needed=v->count*8u;
    const u32 bytes=cap>=needed?needed:cap&~7u;
    /* Short buffers are successful size queries. Write only complete
     * HMODULEs, in bytes; lpcbNeeded always reports the full byte count.
     * Preflight BOTH outputs before touching the first byte. */
    if (!kwin_vm_check(p->vm,needed_out,4,KWIN_VM_W) || (!dst && cap) ||
        (bytes && !kwin_vm_check(p->vm,dst,bytes,KWIN_VM_W))) return fail(p,r,PS_NOACCESS);
    if (kwin_vm_overlap(p->vm,dst,bytes,needed_out,4)) return fail(p,r,PS_INVALID_PARAMETER);
    u64 addresses[KWIN_DLL_MAX_MODULES];
    for (u32 i=0;i<bytes/8u;i++) addresses[i]=v->loaded[i]->base;
    if ((bytes && !kwin_vm_write(p->vm,dst,addresses,bytes)) ||
        !kwin_vm_write(p->vm,needed_out,&needed,4)) return false;
    r->rax=1;
    return true;
}

/* This self-only virtual namespace has the same logical DOS-device alias
 * accepted by kwin_ff_identity for NtOpenFile. Never invent or return a
 * host device path, or report file data for any other process. */
static bool image_name(struct kwin_process *p,struct regs *r,
                       const struct kwin_dll_module *m,const u64 a[12]) {
    const struct kwin_startup_layout *l=&p->layout;
    u16 n,maximum;
    u64 image;
    if (l->params<l->teb || l->params-l->teb>l->bytes ||
        0x70u>l->bytes-(l->params-l->teb)) return false;
    const u8 *record=p->snapshot+(l->params-l->teb)+0x60u;
    memcpy(&n,record,2);
    memcpy(&maximum,record+2,2);
    memcpy(&image,record+8,8);
    if (image!=l->image_path || image<l->teb || image-l->teb>l->bytes ||
        n!=2u*strlen(m->path) || maximum!=n+2u || maximum>l->bytes-(image-l->teb))
        return false;
    const u8 *path=p->snapshot+(image-l->teb);
    for (u32 j=0;j<=n/2u;j++)
        if (path[2u*j]!=(u8)m->path[j] || path[2u*j+1u]) return false;
    const u32 flags=(u32)a[1];
    if (flags>1u) return fail(p,r,PS_INVALID_PARAMETER);
    u32 capacity;
    if (!kwin_vm_read(p->vm,&capacity,a[3],4) || !kwin_vm_check(p->vm,a[3],4,KWIN_VM_W))
        return fail(p,r,PS_NOACCESS);
    u16 output[4u+KWIN_DLL_MAX_PATH]={'\\','?','?','\\'};
    u32 units=flags?4u:0u;
    for (const char *it=m->path;*it;it++) output[units++]=(u8)*it;
    output[units]=0;
    if (capacity<=units) return fail(p,r,PS_SMALL);
    const u32 bytes=(units+1u)*2u;
    if (!kwin_vm_check(p->vm,a[2],bytes,KWIN_VM_W)) return fail(p,r,PS_NOACCESS);
    if (kwin_vm_overlap(p->vm,a[2],bytes,a[3],4)) return fail(p,r,PS_INVALID_PARAMETER);
    if (!kwin_vm_write(p->vm,a[2],output,bytes) || !kwin_vm_write(p->vm,a[3],&units,4))
        return false;
    r->rax=1;
    return true;
}

/* This bridge admits AMD64 PE32+ only. Verify the sealed target's actual
 * header, not its name, a parent PID, or the build host's architecture.
 * A mismatched PE is a loader invariant violation, not a 32-bit process. */
static bool native_image(const struct kwin_process *p,const struct kwin_dll_module *m) {
    u16 mz,machine,magic;
    u32 offset,signature,entry,size;
    if (m->image_size<0x54u || !kwin_vm_read(p->vm,&mz,m->base,2) || mz!=0x5a4d ||
        !kwin_vm_read(p->vm,&offset,m->base+60u,4) || offset<64u ||
        offset>m->image_size-0x54u) return false;
    const u64 address=m->base+offset;
    return kwin_vm_read(p->vm,&signature,address,4) && signature==0x4550 &&
           kwin_vm_read(p->vm,&machine,address+4u,2) && machine==0x8664 &&
           kwin_vm_read(p->vm,&magic,address+24u,2) && magic==0x20b &&
           kwin_vm_read(p->vm,&entry,address+40u,4) && entry==m->entry_rva &&
           kwin_vm_read(p->vm,&size,address+80u,4) && size==m->image_size;
}

/* DWORD cb, DWORD nSize: the Win64 ABI does not require the high halves
 * of these integer parameters to be zero. All output addresses stay 64-bit. */
bool kwin_ff_psapi_call(const struct kwin_ff_psapi *s,struct kwin_process *p,
                         struct regs *r) {
    if (!s || !s->owner || !s->registry || !p || p->vm!=s->owner ||
        !kwin_process_ready(p) || !r || (r->cs&3u)!=3u || !kwin_ff_psapi_op(r->rax))
        return false;
    u64 a[12];
    struct inventory v;
    if (!kwin_invoke_args(p->vm,r,4,a) || !inventory(s,p,&v)) return false;
    if (a[0]!=UINT64_MAX) return fail(p,r,PS_BAD_HANDLE);
    if (r->rax==KFPS_QueryFullProcessImageNameW) return image_name(p,r,v.loaded[0],a);
    if (r->rax==KFPS_IsWow64Process) {
        if (!native_image(p,v.loaded[0])) return false;
        const u32 wow64=0; /* The checked process is native x64, never WOW64. */
        if (!kwin_vm_write(p->vm,a[1],&wow64,4)) return fail(p,r,PS_NOACCESS);
        r->rax=1;
        return true;
    }
    if (r->rax==KFPS_K32EnumProcessModules)
        return enumerate(p,r,&v,a[1],(u32)a[2],a[3]);
    const struct kwin_dll_module *m=NULL;
    if (!a[1] && r->rax!=KFPS_K32GetModuleInformation) m=v.loaded[0];
    else for (u32 i=0;i<v.count;i++) if (v.loaded[i]->base==a[1]) { m=v.loaded[i]; break; }
    if (!m) return fail(p,r,PS_BAD_HANDLE);
    const u32 cap=(u32)a[3];
    if (r->rax==KFPS_K32GetModuleInformation) {
        /* x64 MODULEINFO: lpBaseOfDll, SizeOfImage, zero padding, EntryPoint. */
        const u64 info[3]={m->base,m->image_size,m->entry_rva?m->base+m->entry_rva:0};
        if (cap<sizeof info) return fail(p,r,PS_SMALL);
        if (!kwin_vm_write(p->vm,a[2],info,sizeof info)) return fail(p,r,PS_NOACCESS);
        r->rax=1;
        return true;
    }
    if (!cap) return fail(p,r,PS_SMALL);
    const char *path=m->path;
    if (r->rax==KFPS_K32GetModuleBaseNameW)
        for (const char *it=path;*it;it++) if (*it=='\\') path=it+1;
    const u32 len=(u32)strlen(path);
    u16 output[KWIN_DLL_MAX_PATH];
    const u32 units=len<cap?len:cap-1u;
    for (u32 i=0;i<units;i++) output[i]=(u8)path[i];
    output[units]=0;
    if (!kwin_vm_write(p->vm,a[2],output,(units+1u)*2u)) return fail(p,r,PS_NOACCESS);
    r->rax=units;
    return units || kwin_process_write_error(p,PS_SMALL);
}
