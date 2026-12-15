/* Host-only import census. Not part of KamenOS. No PE is executed, mapped or
 * granted an import. Include the unmodified EXE resolver in this translation
 * unit so the private lookup (including denial routes) is the one we test. */
#include "compat/firefox/kwin_ff_exe.c"
#include "compat/firefox/kwin_ff_manifest.h"
#include "compat/firefox/kwin_crtbytes.h"
#include "win_gdi.h"
#include <openssl/sha.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr,"provider census:%d: %s\n",__LINE__,#x); exit(2); } } while (0)
static unsigned allocations;
static _Alignas(4096) u64 host_root[512];
u64 kwin_vm_test_cr3,kwin_vm_test_cr4,kwin_vm_test_efer;
bool kwin_vm_test_nx=true;
int tz_offset_min;
u64 time_us(void) { return 810000; }
u64 clock_epoch_at(u64 ms) { return 1700000000+ms/1000; }
/* These entry-only operations can never be reached by an import lookup. */
bool kwin_enter_snapshot_fx(const struct regs *r,u8 out[512]) { (void)r; (void)out; abort(); }
bool kwin_enter_restore_xmm(const struct regs *r,const u8 xmm[256]) { (void)r; (void)xmm; abort(); }
#ifdef KWIN_FF_PRIMARY_FX_ENABLED
bool kwin_enter_snapshot_primary_fx(const struct kwin_process *p,const struct regs *r,u8 out[512]) {
    (void)p; (void)r; (void)out; abort();
}
bool kwin_enter_restore_primary_xmm(const struct kwin_process *p,const struct regs *r,const u8 xmm[256]) {
    (void)p; (void)r; (void)xmm; abort();
}
#endif
void *phys_to_virt(u64 addr) { return (void *)(uintptr_t)addr; }
u64 virt_to_phys(void *p) { return (u64)(uintptr_t)p; }
void *kmalloc_try(size_t n) { void *p=malloc(n); CHECK(p); ++allocations; return p; }
void kfree(void *p) { CHECK(p && allocations); --allocations; free(p); }
void klog(const char *fmt,...) { (void)fmt; CHECK(false); }

bool m19_late_init(struct kwin_ff_namespace *);
void m19_late_close(void);
u32 m19_late_candidate(kwin_vm *,const char *,const char *,u16);

static struct kwin_ff_namespace ns;
static u8 *assets[KFI_MAX];

/* Python has verified these five private files. Recheck the exact bytes
 * received via stdin against the kernel manifest before registration. */
static void read_closure(void) {
    for (unsigned j=0;j<KFI_MAX;j++) {
        const struct kfi_asset *a=kfi_assets+j;
        u8 digest[SHA256_DIGEST_LENGTH];
        char hex[2*SHA256_DIGEST_LENGTH+1];
        assets[j]=malloc(a->bytes);
        CHECK(assets[j] && fread(assets[j],1,a->bytes,stdin)==a->bytes);
        CHECK(SHA256(assets[j],a->bytes,digest));
        for (unsigned i=0;i<sizeof digest;++i)
            snprintf(hex+2*i,3,"%02x",(unsigned)digest[i]);
        CHECK(!strcmp(hex,a->sha256));
        struct kwin_pe_plan plan;
        CHECK(kwin_pe_parse(assets[j],a->bytes,&plan)==KWIN_PE_OK);
        if (j<KVER_IMAGES) CHECK(kwin_version_add(&ns.versions,j,&plan,assets[j],a->bytes));
        CHECK(kwin_ff_identity_add(&ns.identity,j,a->name,assets[j],a->bytes,hex));
    }
}

/* No signed files? Test only real, independent service lookups that
 * can be enabled without an installation. Never fake an identity. */
static void independent(kwin_vm *vm) {
    CHECK(kwin_dll_init(&ns.reg,EXE_IMAGE,KFX_BASE,KFX_SIZE,0x3aeb0,kwf_builtin,NULL)==KWIN_DLL_OK);
    CHECK(kwin_dll_builtin(&ns.reg,"C:\\Windows\\System32\\kernel32.dll",
                           KWIN_THUNK_VA,8192)==KWIN_DLL_OK);
    CHECK(kwf_enable(&ns.reg,vm));
    CHECK(kwin_ff_handles_enable(&ns.handles,vm));
    CHECK(kwin_ff_token_enable(&ns.token,&ns.handles));
    CHECK(kwin_ff_policy_enable(&ns.policy,&ns.handles));
    CHECK(kwin_ff_registry_enable(&ns.registry,vm));
    CHECK(kwin_winrt_enable(&ns.winrt,vm));
    CHECK(kwin_userobjects_enable(&ns.userobjects,vm));
    CHECK(kwin_ntstrings_enable(&ns.strings,vm));
}
static u64 independent_lookup(const char *dll,const char *sym,u16 ord) {
    const u64 candidates[]={
        kwin_dll_resolve(&ns.reg,dll,sym,ord),
        kwin_ff_handles_import(&ns.handles,dll,sym,ord),
        kwin_ff_token_import(&ns.token,dll,sym,ord),
        kwin_ff_policy_import(&ns.policy,dll,sym,ord),
        kwin_ff_registry_import(&ns.registry,dll,sym,ord),
        kwin_winrt_import(&ns.winrt,dll,sym,ord),
        kwin_userobjects_import(&ns.userobjects,dll,sym,ord),
        kwin_ntstrings_import(&ns.strings,dll,sym,ord),
    };
    u64 found=0;
    for (unsigned i=0;i<ARRAY_LEN(candidates);i++) if (candidates[i]) {
        CHECK(!found);
        found=candidates[i];
    }
    return found;
}

static void desktop_contracts(void) {
#define UI(n,argc) printf("gui\tuser32.dll\t%s\t%u\n",#n,(unsigned)KWU_##n);
#define G(n,op,argc) printf("gui\tgdi32.dll\t%s\t%u\n",#n,(unsigned)(op));
#define U(n,op,argc) printf("gui\tuser32.dll\t%s\t%u\n",#n,(unsigned)(op));
    KWU_OPS(UI)
    KWIN_GDI_APIS(G)
    KWIN_GDI_USER_APIS(U)
#undef UI
#undef G
#undef U
}

int main(int argc,char **argv) {
    const bool full=argc==2 && !strcmp(argv[1],"closure");
    CHECK(full || (argc==2 && !strcmp(argv[1],"independent")));
    if (full) read_closure();
    kwin_vm_test_cr3=virt_to_phys(host_root);
    kwin_vm *vm=kwin_vm_create();
    CHECK(vm && kwin_invoke_map(vm));
    if (full) {
        CHECK(kwin_ff_live_map(vm));
        CHECK(kwin_ff_namespace_enable(&ns,vm,EXE_IMAGE,KFX_BASE,KFX_SIZE,0x3aeb0,KWIN_THUNK_VA,8192));
        CHECK(m19_late_init(&ns));
    } else independent(vm);
    desktop_contracts();
    char row[10000];
    while (fgets(row,sizeof row,stdin)) {
        char *end=strchr(row,'\n');
        CHECK(end && end[1]==0);
        *end=0;
        char *name=strchr(row,'\t');
        CHECK(name && name!=row);
        *name++=0;
        char *expected=strchr(name,'\t');
        CHECK(expected && expected!=name);
        *expected++=0;
        unsigned long want=strtoul(expected,&end,10);
        CHECK(*expected && !*end && want<KWIN_OP_END);
        u16 ordinal=0;
        if (*name=='#') {
            unsigned long number=strtoul(name+1,&end,10);
            CHECK(name[1] && !*end && number<=UINT16_MAX);
            ordinal=(u16)number;
            name=NULL;
        }
        u64 address=0;
        if (full) {
            CHECK(lookup(&ns,row,name,ordinal,&address));
        } else address=independent_lookup(row,name,ordinal);
        u32 op=0;
        if (address) {
            CHECK(address>=KWIN_THUNK_VA && address-KWIN_THUNK_VA<KWIN_THUNK_BYTES);
            op=KWIN_OP_LOW+(u32)((address-KWIN_THUNK_VA)/KWIN_THUNK_LEN);
            CHECK(kwin_invoke_address(op)==address && (!want || op==want));
        }
        CHECK(!full || !want || op==want);
        /* A pinned table opcode is evidence about the signed launcher
         * only. Even in independent mode the opcode owner must exist. */
        const u32 checked=op?op:(u32)want;
        const unsigned owner=checked?(unsigned)kwin_ff_owner_for(checked):0;
        if (checked) {
            CHECK(kcrt_exact(vm,checked));
            CHECK(owner || checked==KFC_CreateProcessW || checked==KFX_DENY_WRITE || checked==KFX_DENY_THREAD);
        }
        u32 late=full?m19_late_candidate(vm,row,name,ordinal):0;
        printf("result\t%u\t%u\t%u\n",op,owner,late);
    }
    CHECK(!ferror(stdin) && !kwin_vm_cr3(vm) && !ns.reg.failed);
    if (full) m19_late_close();
    kwin_ff_namespace_close(&ns);
    kwin_vm_destroy(vm);
    for (unsigned j=0;j<KFI_MAX;j++) free(assets[j]);
    CHECK(!allocations);
    return 0;
}
