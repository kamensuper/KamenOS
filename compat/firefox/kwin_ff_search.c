/* Search policy for names in the existing x64 guest module registry.
 * Only canonical parent directories already established by main image
 * and virtual kernel32 are representable. Never store a guest path. */
#include "kwin_ff_search.h"
#include "kwin_crtbytes.h"
#include "../dll/kwin_bytes.h"

enum { NO_PATH=3, BAD_ARG=87, BAD_NAME=123, RANGE=206, ACCESS=998, UNICODE=1113 };
#define KFS_ROW(name,op,argc) {#name,"kernel32.dll",op,argc},
static const struct kcrt_contract exports[]={
    KWIN_FF_SEARCH_APIS(KFS_ROW)
};
#undef KFS_ROW

bool kwin_ff_search_enable(struct kwin_ff_search *s,struct kwin_dll_registry *reg,
                           const kwin_vm *vm) {
    if (!s || s->owner || s->reg || !vm || kwin_vm_cr3(vm) || !reg ||
        !reg->count || reg->count>KWIN_DLL_MAX_MODULES || reg->failed ||
        reg->linked || reg->modules[0].kind!=KWIN_DLL_MAIN ||
        reg->search.active || reg->search.defaults || reg->search.user) return false;
    const struct kwin_dll_module *host=kwin_dll_find(reg,"kernel32.dll");
    if (!host || host->kind!=KWIN_DLL_BUILTIN) return false;
    for (u32 i=0;i<ARRAY_LEN(exports);i++) {
        u64 address=kwin_invoke_address(exports[i].op);
        if (!kcrt_exact(vm,exports[i].op) || address<host->base ||
            host->image_size<KWIN_THUNK_LEN || address-host->base>host->image_size-KWIN_THUNK_LEN)
            return false;
    }
    reg->search.active=true;
    s->reg=reg;
    s->owner=vm;
    return true;
}
bool kwin_ff_search_op(u64 op) {
    return kcrt_lookup(exports,ARRAY_LEN(exports),op)!=NULL;
}
u64 kwin_ff_search_import(const struct kwin_ff_search *s,const char *dll,
                           const char *name,u16 ordinal) {
    if (!s || !s->owner || !s->reg || s->reg->failed || !s->reg->search.active ||
        !dll || strcmp(dll,"kernel32.dll") || !name || ordinal) return 0;
    for (u32 i=0;i<ARRAY_LEN(exports);i++)
        if (!strcmp(exports[i].name,name) && kcrt_exact(s->owner,exports[i].op))
            return kwin_invoke_address(exports[i].op);
    return 0;
}
static bool parent_matches(const char *file,const char *dir,u32 len) {
    u32 last=0;
    for (u32 j=0;j<KWIN_DLL_MAX_PATH && file[j];j++) if (file[j]=='\\') last=j;
    if (last!=len || len<2) return false;
    for (u32 j=0;j<len;j++) if (kdfold(file[j])!=kdfold(dir[j])) return false;
    return true;
}
static u32 user_dir(struct kwin_ff_search *s,u64 at) {
    struct kwin_dll_registry *reg=s->reg;
    /* On this guest NULL resets the extra directory, and L"" removes
     * the current directory. Neither can introduce an ambient search:
     * even at startup there is no ambient current-directory source. */
    if (!at) { reg->search.user=0; return 0; }
    if (at>=KWIN_VM_END) return ACCESS;
    char path[KWIN_DLL_MAX_PATH];
    u32 n=0;
    for (;n<KWIN_DLL_MAX_PATH;n++) {
        u16 c=0;
        if (!kwin_vm_read(s->owner,&c,at+2*n,2)) return ACCESS;
        if (!c) break;
        if (c>127) return UNICODE;
        if (c<32 || c==127 || c=='?' || c=='*' || c=='|' || c=='"' ||
            c=='<' || c=='>' || (c==':' && n!=1)) return BAD_NAME;
        path[n]=c=='/'?'\\':(char)c;
    }
    if (n==KWIN_DLL_MAX_PATH) return RANGE;
    if (!n) { reg->search.user=0; return 0; }
    if (n<3 || path[1]!=':' || path[2]!='\\') return BAD_NAME;
    if (path[n-1]=='\\') --n;
    const struct kwin_dll_module *host=kwin_dll_find(reg,"kernel32.dll");
    if (!host || host->kind!=KWIN_DLL_BUILTIN) return NO_PATH;
    u32 mask=0;
    if (parent_matches(reg->modules[0].path,path,n)) mask|=KDS_APP;
    if (parent_matches(host->path,path,n)) mask|=KDS_SYSTEM;
    if (!mask) return NO_PATH;
    reg->search.user=mask;
    return 0;
}
bool kwin_ff_search_call(struct kwin_ff_search *s,struct kwin_process *p,struct regs *r) {
    if (!s || !s->owner || !s->reg || !s->reg->linked || s->reg->failed ||
        !s->reg->search.active || !p || p->vm!=s->owner || !kwin_process_ready(p) ||
        !r || (r->cs&3)!=3) return false;
    const struct kcrt_contract *e=kcrt_lookup(exports,ARRAY_LEN(exports),r->rax);
    u64 a[12];
    if (!e || !kcrt_exact(p->vm,e->op) || !kwin_invoke_args(p->vm,r,e->argc,a)) return false;
    u32 status=0;
    switch (e->op) {
    case KFSEARCH_SetDefaultDllDirectories: {
        u32 flags=(u32)a[0],all=KDS_APP|KDS_SYSTEM|KDS_USER;
        if (!flags || flags&~(all|KDS_DEFAULT)) status=BAD_ARG;
        else {
            if (flags&KDS_DEFAULT) flags=all;
            /* No reset to an ambient loader. Once installed, the default
             * profile cannot lose a previously requested directory. */
            if (s->reg->search.defaults&~flags) status=BAD_ARG;
            else s->reg->search.defaults=flags;
        }
        break;
    }
    case KFSEARCH_SetDllDirectoryW: status=user_dir(s,a[0]); break;
    case KFSEARCH_AreFileApisANSI:
        /* Narrow paths use the ANSI (Windows-1252) profile, never OEM.
         * This profile does not expose a switch to an OEM code page. */
        break;
    default: return false;
    }
    r->rax=status?0:1;
    return !status || kwin_process_write_error(p,status);
}
