/* KamenOS: guest-visible loader operations. All guest buffers pass through
 * kwin_vm_*; no guest address is ever dereferenced as a native pointer. */
#include "kwin_dll_vm.h"
#include "kwin_bytes.h"

#define ENUM_ID(name,id,count) OP_##name = id,
enum { KWIN_DLL_APIS(ENUM_ID) };
#undef ENUM_ID
enum {
    ERR_HANDLE=6, ERR_NOT_ENOUGH_MEMORY=8, ERR_INVALID_PARAMETER=87,
    ERR_INSUFFICIENT_BUFFER=122, ERR_MOD_NOT_FOUND=126, ERR_PROC_NOT_FOUND=127,
    ERR_BAD_NAME=123, ERR_NOACCESS=998, ERR_UNICODE=1113,
    FLAG_PIN=1, FLAG_BORROW=2, FLAG_FROM_ADDRESS=4,
    SEARCH_APP=KDS_APP, SEARCH_SYSTEM=KDS_SYSTEM, SEARCH_DEFAULT=KDS_DEFAULT
};

bool kwin_dll_map(const struct kwin_dll_registry *r, kwin_vm *vm) {
    if (!r || !r->linked || r->failed || !r->count || r->count>KWIN_DLL_MAX_MODULES || !vm)
        return false;
    for (u32 j=0; j<r->count; ++j) {
        const struct kwin_dll_module *m=&r->modules[j];
        if (m->kind!=KWIN_DLL_PRIVATE) {
            if (!kwin_vm_check(vm,m->base,1,KWIN_VM_R)) return false;
            continue;
        }
        const struct kwin_pe_plan *p=m->plan;
        if (!p || !m->image || !kwin_vm_map(vm,m->base,p->headers_size,KWIN_VM_R,
                                            m->image,p->headers_size)) return false;
        for (u32 i=0;i<p->section_count;i++) {
            const struct kwin_pe_section *s=&p->sections[i];
            u32 perms=KWIN_VM_R | (s->flags&KWIN_PE_W?KWIN_VM_W:0) |
                                   (s->flags&KWIN_PE_X?KWIN_VM_X:0);
            if (!kwin_vm_map(vm,m->base+s->rva,s->size,perms,m->image+s->rva,s->size))
                return false;
        }
    }
    return true;
}

/* This milestone supports the unambiguous ASCII subset of ANSI and UTF-16.
 * Byte-by-byte reads allow a valid NUL in the last byte(s) of a page. */
static u32 user_name(const kwin_vm *vm,u64 addr,bool wide,char *dst,u32 cap) {
    if (!kdguest(addr)) return ERR_NOACCESS;
    for (u32 i=0;i<cap;++i) {
        u16 c=0;
        if (!kwin_vm_read(vm,&c,addr,wide?2:1)) return ERR_NOACCESS;
        if (c>127) return ERR_UNICODE;
        dst[i]=(char)c;
        if (!c) return i ? 0 : ERR_BAD_NAME;
        if (c<32 || c==127) return ERR_BAD_NAME;
        addr+=wide?2:1;
    }
    return ERR_BAD_NAME;
}

static bool fail(u32 *last_error,u32 code) {
    *last_error=code;
    return true;
}
static bool module_file(struct kwin_dll_registry *r,kwin_vm *vm,const u64 a[12],
                        bool wide,u64 *value,u32 *err) {
    const struct kwin_dll_module *m=a[0]?kwin_dll_by_address(r,a[0],false):&r->modules[0];
    if (!m) return fail(err,ERR_HANDLE);
    u32 capacity=(u32)a[2];
    if (!capacity) return fail(err,ERR_INSUFFICIENT_BUFFER);
    u32 n=(u32)strlen(m->path);
    u32 copy=n>=capacity?capacity:n+1;
    u8 tmp[KWIN_DLL_MAX_PATH*2];
    for (u32 i=0;i<copy;++i) {
        u8 c=i+1<copy?(u8)m->path[i]:0;
        if (wide) { tmp[i*2]=c; tmp[i*2+1]=0; }
        else tmp[i]=c;
    }
    if (!kwin_vm_write(vm,a[1],tmp,copy*(wide?2u:1u))) return fail(err,ERR_NOACCESS);
    if (n>=capacity) *err=ERR_INSUFFICIENT_BUFFER;
    *value=n>=capacity?capacity:n;
    return true;
}

static bool get_handle(struct kwin_dll_registry *r,kwin_vm *vm,const u64 a[12],
                       bool wide,bool ex,u64 *value,u32 *err) {
    const u32 flags=ex?(u32)a[0]:FLAG_BORROW;
    const u64 what=a[ex?1:0];
    struct kwin_dll_module *m=NULL;
    u32 status=0;
    if ((flags&~7u) || ((flags&FLAG_BORROW)&&(flags&FLAG_PIN))) {
        status=ERR_INVALID_PARAMETER;
    } else if (flags&FLAG_FROM_ADDRESS) {
        if (kwin_vm_check(vm,what,1,KWIN_VM_R)) m=kwin_dll_by_address(r,what,true);
    } else if (!what) {
        m=&r->modules[0];
    } else {
        char name[KWIN_DLL_MAX_PATH];
        status=user_name(vm,what,wide,name,sizeof name);
        if (!status) m=kwin_dll_find(r,name);
    }
    if (!status && !m) status=ERR_MOD_NOT_FOUND;
    if (!status && !(flags&FLAG_BORROW) && m->refs==UINT32_MAX)
        status=ERR_NOT_ENOUGH_MEMORY;
    const u64 handle=status?0:m->base;
    if (ex && !kwin_vm_write(vm,a[2],&handle,sizeof handle)) return fail(err,ERR_NOACCESS);
    if (status) return fail(err,status);
    if (!(flags&FLAG_BORROW)) ++m->refs;
    if (flags&FLAG_PIN) m->pinned=true;
    *value=ex?1:handle;
    return true;
}

/* Compare trusted registered DOS parents only. Each basename is unique;
 * filtering the sole match is equivalent to searching only eligible roots.
 * Never reinterpret a user path as a new directory or a module source. */
static bool same_parent(const char *a,const char *b) {
    u32 ai=0,bi=0;
    for (u32 j=0;j<KWIN_DLL_MAX_PATH && a[j];j++) if (a[j]=='\\') ai=j;
    for (u32 j=0;j<KWIN_DLL_MAX_PATH && b[j];j++) if (b[j]=='\\') bi=j;
    if (ai<2 || ai!=bi) return false;
    for (u32 j=0;j<ai;j++) if (kdfold(a[j])!=kdfold(b[j])) return false;
    return true;
}
static bool in_search(struct kwin_dll_registry *r,const struct kwin_dll_module *m,
                      u32 flags,bool absolute) {
    const struct kwin_dll_module *system=kwin_dll_find(r,"kernel32.dll");
    if (!system || system->kind!=KWIN_DLL_BUILTIN) return false;
    u32 location=0;
    if (same_parent(m->path,r->modules[0].path)) location|=KDS_APP;
    if (same_parent(m->path,system->path)) location|=KDS_SYSTEM;
    if (!location) return false;
    /* A full predeclared path needs no basename lookup. Its dependencies
     * were resolved under the trusted static graph before this call. */
    if (absolute && !flags) return true;
    u32 allow=flags?flags:r->search.defaults;
    if (!allow || (allow&KDS_DEFAULT)) allow=KDS_SYSTEM|KDS_APP|KDS_USER;
    if (allow&KDS_USER) allow|=r->search.user;
    return !!(allow&location);
}
static bool load(struct kwin_dll_registry *r,kwin_vm *vm,const u64 a[12],
                 bool wide,bool ex,u64 *value,u32 *err) {
    const u32 flags=ex?(u32)a[2]:0;
    u32 permitted=SEARCH_APP|SEARCH_SYSTEM|SEARCH_DEFAULT|(r->search.active?KDS_USER:0);
    if (!a[0] || (ex && a[1]) || (flags&~permitted))
        return fail(err,ERR_INVALID_PARAMETER);
    char name[KWIN_DLL_MAX_PATH];
    u32 status=user_name(vm,a[0],wide,name,sizeof name);
    if (status) return fail(err,status);
    struct kwin_dll_module *m=kwin_dll_find(r,name);
    if (!m || m->kind==KWIN_DLL_MAIN) return fail(err,ERR_MOD_NOT_FOUND);
    if (r->search.active) {
        bool absolute=name[0] && name[1]==':' && name[2]=='\\';
        if (!in_search(r,m,flags,absolute)) return fail(err,ERR_MOD_NOT_FOUND);
    } else if (flags && !(flags&SEARCH_DEFAULT)) {
        u32 scope=m->kind==KWIN_DLL_BUILTIN ? SEARCH_SYSTEM : SEARCH_APP;
        if (!(flags&scope)) return fail(err,ERR_MOD_NOT_FOUND);
    }
    if (m->refs==UINT32_MAX) return fail(err,ERR_NOT_ENOUGH_MEMORY);
    ++m->refs;
    *value=m->base;
    return true;
}

bool kwin_dll_call(struct kwin_dll_registry *r,kwin_vm *vm,u32 op,
                   const u64 a[12],u64 *value,u32 *err) {
    if (!r || !vm || !a || !value || !err || !r->linked || r->failed ||
        !r->count || r->count>KWIN_DLL_MAX_MODULES) return false;
    *value=0;
    /* Initializers execute under a process-local loader lock. The lab has
     * only one guest thread, so recursive mutations fail instead of waiting. */
    if (r->initializing && (op==OP_LoadLibraryA || op==OP_LoadLibraryW ||
        op==OP_LoadLibraryExA || op==OP_LoadLibraryExW || op==OP_FreeLibrary ||
        ((op==OP_GetModuleHandleExA || op==OP_GetModuleHandleExW) &&
         !((u32)a[0]&FLAG_BORROW)))) return fail(err,170); /* ERROR_BUSY */
    switch (op) {
    case OP_GetModuleHandleA: case OP_GetModuleHandleW:
        return get_handle(r,vm,a,op==OP_GetModuleHandleW,false,value,err);
    case OP_GetModuleHandleExA: case OP_GetModuleHandleExW:
        return get_handle(r,vm,a,op==OP_GetModuleHandleExW,true,value,err);
    case OP_GetModuleFileNameA: case OP_GetModuleFileNameW:
        return module_file(r,vm,a,op==OP_GetModuleFileNameW,value,err);
    case OP_LoadLibraryA: case OP_LoadLibraryW:
        return load(r,vm,a,op==OP_LoadLibraryW,false,value,err);
    case OP_LoadLibraryExA: case OP_LoadLibraryExW:
        return load(r,vm,a,op==OP_LoadLibraryExW,true,value,err);
    case OP_FreeLibrary: {
        struct kwin_dll_module *m=kwin_dll_by_address(r,a[0],false);
        if (!m || (!m->refs && !m->pinned)) return fail(err,ERR_HANDLE);
        if (m->refs) --m->refs;  /* static dependency stays mapped until teardown */
        *value=1;
        return true;
    }
    case OP_GetProcAddress: {
        struct kwin_dll_module *m=kwin_dll_by_address(r,a[0],false);
        if (!m) return fail(err,ERR_HANDLE);
        char name[KWIN_LINK_MAX_NAME];
        bool by_ordinal=a[1]<=UINT16_MAX;
        if (!by_ordinal) {
            u32 status=user_name(vm,a[1],false,name,sizeof name);
            if (status) return fail(err,status);
        }
        u64 address=kwin_dll_resolve(r,m->name,by_ordinal?NULL:name,
                                     by_ordinal?(u16)a[1]:0);
        if (!address || !kwin_vm_check(vm,address,1,KWIN_VM_R|KWIN_VM_X))
            return fail(err,ERR_PROC_NOT_FOUND);
        *value=address;
        return true;
    }
    default:
        return false;
    }
}
