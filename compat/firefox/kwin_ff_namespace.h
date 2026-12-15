/* The one unpublished provider set used by the authentic Firefox attempt.
 * Every route requires a real service and a byte-verified RX bridge. Never
 * manufacture targets for missing imports. A match does not assert startup. */
#pragma once
#include "kwin_bind.h"
#include "kwin_ff_services.h"
#include "kwin_ff_handles.h"
#include "kwin_version.h"
#include "kwin_ntstrings.h"
#include "kwin_ff_directories.h"
#include "kwin_ff_wait.h"
#ifdef KWIN_FF_POOL_ENABLED
#include "kwin_ff_pool.h"
#ifdef KWIN_FF_TRIO_ENABLED
#include "kwin_ff_thread.h"
#endif
#endif
#include "kwin_ff_job.h"
#include "kwin_ff_token.h"
#include "kwin_ff_policy.h"
#include "kwin_ff_unwind.h"
#include "kwin_ff_identity.h"
#include "kwin_ff_filemeta.h"
#include "kwin_ff_find.h"
#include "kwin_ff_scratch.h"
#include "kwin_ff_srw.h"
#include "kwin_ff_cs.h"
#include "kwin_ff_personality.h"
#include "kwin_ff_registry.h"
#include "kwin_ff_search.h"
#include "kwin_ff_bootstrap.h"
#include "kwin_ff_local.h"
#include "kwin_crtstrings.h"
#include "kwin_crtconvert.h"
#include "kwin_crtargs.h"
#include "kwin_crttrans.h"
#include "kwin_crtpolicy.h"
#include "kwin_crtpath.h"
#include "kwin_crtmath.h"
#include "kwin_crtio.h"
#include "kwin_crttime.h"
#include "kwin_crtlocale.h"
#include "kwin_crtfmt.h"
#include "kwin_crtinit.h"
#include "kwin_crtenv.h"
#include "kwin_ff_sections.h"
#include "kwin_ff_psapi.h"
#include "kwin_ff_paths.h"
#include "kwin_ff_query.h"
#include "kwin_userobjects.h"
#include "kwin_nls.h"
#include "kwin_winrt.h"
#include "kwin_message.h"
#include "kwin_topology.h"
#include "kwin_diagnostics.h"
#include "kwin_usage.h"
struct kwin_ff_namespace {
    struct kwin_dll_registry reg;
    struct kwin_ff_handles handles;
    struct kwin_versions versions;
    struct kwin_ntstrings strings;
    struct kwin_ff_directories dirs;
    struct kwin_ff_wait wait;
#ifdef KWIN_FF_POOL_ENABLED
    struct kwin_ff_pool pool;
#ifdef KWIN_FF_TRIO_ENABLED
    struct kwin_ff_thread thread;
#endif
#endif
    struct kwin_ff_job job;
    struct kwin_ff_token token;
    struct kwin_ff_policy policy;
    struct kwin_ff_unwind unwind;
    struct kwin_ff_identity identity;
    struct kwin_ff_filemeta filemeta;
    struct kwin_ff_find find;
    struct kwin_ff_scratch scratch;
    struct kwin_ff_srw srw;
    struct kwin_ff_cs cs;
    struct kwin_ff_personality personality;
    struct kwin_ff_registry registry;
    struct kwin_ff_search search;
    struct kwin_ff_boot boot;
    struct kwin_ff_local local;
    struct kwin_crtstrings crtstrings;
    struct kwin_crtconvert crtconvert;
    struct kwin_crtargs crtargs;
    struct kwin_crttrans crttrans;
    struct kwin_crtpolicy crtpolicy;
    struct kwin_crtpath crtpath;
    struct kwin_crtmath crtmath;
    struct kwin_crtio crtio;
    struct kwin_crttime crttime;
    struct kwin_crtlocale crtlocale;
    struct kwin_crtfmt crtfmt;
    struct kwin_crtinit crtinit;
    struct kwin_crtenv crtenv;
    struct kwin_ff_sections sections;
    struct kwin_ff_psapi psapi;
    struct kwin_ff_paths paths;
    struct kwin_ff_query query;
    struct kwin_userobjects userobjects;
    struct kwin_nls nls;
    struct kwin_winrt winrt;
    struct kwin_message message;
    struct kwin_topology topology;
    struct kwin_diagnostics diagnostics;
    struct kwin_usage usage;
    kwin_vm *owner;
};
static inline bool kwin_ff_namespace_enable(struct kwin_ff_namespace *n,kwin_vm *vm,
                    const char *path,u64 base,u32 size,u32 entry,u64 bridge,u32 span) {
    if (!n || n->owner || !vm || kwin_vm_cr3(vm) || !path) return false;
    if (kwin_dll_init(&n->reg,path,base,size,entry,kwf_builtin,NULL)!=KWIN_DLL_OK ||
        kwin_dll_builtin(&n->reg,"C:\\Windows\\System32\\kernel32.dll",bridge,span)!=KWIN_DLL_OK ||
        !kwf_enable(&n->reg,vm) ||
        !kwin_ff_handles_enable(&n->handles,vm) ||
        !kwin_ntstrings_enable(&n->strings,vm) ||
        !kwin_ff_directories_open(&n->dirs,&n->reg,vm) ||
        !kwin_ff_wait_enable(&n->wait,&n->handles) ||
#ifdef KWIN_FF_POOL_ENABLED
        !kwin_ff_pool_enable(&n->pool,&n->handles,&n->reg) ||
#endif
        !kwin_ff_unwind_open(&n->unwind,vm) ||
        !kwin_ff_identity_enable(&n->identity,&n->handles) ||
        !kwin_ff_filemeta_enable(&n->filemeta,&n->identity) ||
        !kwin_ff_find_enable(&n->find,&n->identity) ||
        !kwin_ff_scratch_enable(&n->scratch,&n->identity) ||
        !kwin_ff_srw_enable(&n->srw,vm) ||
        !kwin_ff_cs_enable(&n->cs,vm) ||
        !kwin_ff_personality_enable(&n->personality,vm) ||
        !kwin_ff_registry_enable(&n->registry,vm) ||
        !kwin_ff_search_enable(&n->search,&n->reg,vm) ||
        !kwin_ff_boot_enable(&n->boot,vm) ||
        !kwin_ff_local_enable(&n->local,vm) ||
        !kwin_crtstrings_enable(&n->crtstrings,vm) ||
        !kwin_crtconvert_enable(&n->crtconvert,vm) ||
        !kwin_crtargs_enable(&n->crtargs,vm) ||
        !kwin_crttime_enable(&n->crttime,vm) ||
        !kwin_crtpath_enable(&n->crtpath,vm) ||
        !kwin_crtmath_enable(&n->crtmath,vm) ||
        !kwin_crtlocale_enable(&n->crtlocale,vm) ||
        !kwin_crtfmt_enable(&n->crtfmt,vm) ||
        !kwin_crtinit_enable(&n->crtinit,vm) ||
        !kwin_ff_job_enable(&n->job,&n->handles,&n->crtinit) ||
        !kwin_ff_token_enable(&n->token,&n->handles) ||
        !kwin_ff_policy_enable(&n->policy,&n->handles) ||
        !kwin_crtenv_enable(&n->crtenv,vm) ||
        !kwin_crtio_enable(&n->crtio,vm,&n->identity,&n->crtenv,&n->crtfmt) ||
        !kwin_crtpolicy_enable(&n->crtpolicy,vm,&n->crtinit,&n->crtstrings,&n->crtpath,&n->identity) ||
        !kwin_crttrans_enable(&n->crttrans,vm,&n->crtinit,&n->crtstrings,&n->crtmath) ||
        !kwin_ff_sections_enable(&n->sections,&n->handles) ||
        !kwin_ff_psapi_open(&n->psapi,&n->reg,vm) ||
        !kwin_ff_paths_enable(&n->paths,vm) ||
        !kwin_ff_query_enable(&n->query,&n->identity) ||
        !kwin_nls_enable(&n->nls,vm) ||
        !kwin_winrt_enable(&n->winrt,vm) ||
        !kwin_message_enable(&n->message,vm) ||
        !kwin_topology_enable(&n->topology,vm) ||
        !kwin_diagnostics_enable(&n->diagnostics,vm) ||
        !kwin_usage_enable(&n->usage,vm) ||
        !kwin_userobjects_enable(&n->userobjects,vm) ||
        !kwin_version_enable(&n->versions,vm)) return false;
#ifdef KWIN_FF_TRIO_ENABLED
    if (!kwin_ff_thread_enable(&n->thread,&n->handles,&n->local,&n->crtstrings)) return false;
    n->thread.locale=&n->crtlocale;
#endif
    n->owner=vm;
    return true;
}
static inline bool kwin_ff_namespace_open(struct kwin_ff_namespace *n,kwin_vm *vm,
                                         const struct kwin_pe_plan *exe) {
    return exe && kwin_ff_namespace_enable(n,vm,"C:\\Mozilla\\firefox.exe",exe->image_base,
                 exe->image_size,exe->entry_rva,KWIN_BRIDGE_VA,3*KWIN_VM_PAGE_SIZE);
}
static inline void kwin_ff_namespace_close(struct kwin_ff_namespace *n) {
#ifdef KWIN_FF_TRIO_ENABLED
    if (n) kwin_ff_thread_release(&n->thread);
#endif
    if (n) {
        kwin_nls_release(&n->nls);
        kwin_winrt_release(&n->winrt);
        kwin_message_release(&n->message);
        kwin_topology_release(&n->topology);
        kwin_diagnostics_release(&n->diagnostics);
        kwin_usage_release(&n->usage);
        kwin_userobjects_release(&n->userobjects);
        kwin_ff_srw_release(&n->srw);
        kwin_crttrans_release(&n->crttrans);
        kwin_crtpolicy_release(&n->crtpolicy);
        kwin_crtconvert_release(&n->crtconvert);
        kwin_crtpath_release(&n->crtpath);
        kwin_crtmath_release(&n->crtmath);
        kwin_crtio_release(&n->crtio);
        kwin_crtlocale_release(&n->crtlocale);
        kwin_crtfmt_release(&n->crtfmt);
        kwin_crtinit_release(&n->crtinit);
        kwin_crtenv_release(&n->crtenv);
        kwin_ff_cs_release(&n->cs);
        kwin_ff_registry_release(&n->registry);
        kwin_ff_boot_release(&n->boot);
        kwin_ff_local_release(&n->local);
        kwin_ff_scratch_release(&n->scratch);
        kwin_ff_handles_release(&n->handles);
        memset(n,0,sizeof *n);
    }
}

/* Require exactly the same unique service owner on both sides: an import
 * must resolve to that owner's thunk, and the eventual dispatcher must
 * choose that owner. Ambiguity is a hard error, never first-match wins. */
enum kwin_ff_owner {
    FF_NO_OWNER=0, FF_OWNER_CORE,
    FF_OWNER_HANDLES,
    FF_OWNER_NT,
    FF_OWNER_DIRS,
    FF_OWNER_WAIT,
#ifdef KWIN_FF_POOL_ENABLED
    FF_OWNER_POOL,
#ifdef KWIN_FF_TRIO_ENABLED
    FF_OWNER_THREAD,
#endif
#endif
    FF_OWNER_JOB,
    FF_OWNER_TOKEN,
    FF_OWNER_POLICY,
    FF_OWNER_UNWIND,
    FF_OWNER_IDENTITY,
    FF_OWNER_FILEMETA,
    FF_OWNER_FIND,
    FF_OWNER_SCRATCH,
    FF_OWNER_SRW,
    FF_OWNER_CS,
    FF_OWNER_PERSONALITY,
    FF_OWNER_REGISTRY,
    FF_OWNER_SEARCH,
    FF_OWNER_BOOT,
    FF_OWNER_LOCAL,
    FF_OWNER_CRT,
    FF_OWNER_CRTCONVERT,
    FF_OWNER_CRTARGS,
    FF_OWNER_CRTTRANS,
    FF_OWNER_CRTPOLICY,
    FF_OWNER_CRTPATH,
    FF_OWNER_CRTMATH,
    FF_OWNER_CRTIO,
    FF_OWNER_CRTTIME,
    FF_OWNER_CRTLOCALE,
    FF_OWNER_CRTFMT,
    FF_OWNER_CRTINIT,
    FF_OWNER_CRTENV,
    FF_OWNER_SECTIONS,
    FF_OWNER_PSAPI,
    FF_OWNER_PATHS,
    FF_OWNER_QUERY,
    FF_OWNER_NLS,
    FF_OWNER_WINRT,
    FF_OWNER_MESSAGE,
    FF_OWNER_TOPOLOGY,
    FF_OWNER_DIAGNOSTICS,
    FF_OWNER_USAGE,
    FF_OWNER_USEROBJECTS,
    FF_OWNER_VERSION, FF_OWNERS
};
static inline enum kwin_ff_owner kwin_ff_owner_for(u64 op) {
    const bool owns[FF_OWNERS]={
        [FF_OWNER_CORE]=kwf_service_op(op),
        [FF_OWNER_HANDLES]=kwin_ff_handles_op(op),
        [FF_OWNER_NT]=op>=KNTSTR_RtlInitAnsiString && op<=KNTSTR_memset,
        [FF_OWNER_DIRS]=op>=KFD_GetWindowsDirectoryW && op<=KFD_GetTempPathW,
        [FF_OWNER_UNWIND]=kwin_ff_unwind_op(op),
        [FF_OWNER_WAIT]=kwin_ff_wait_op(op),
#ifdef KWIN_FF_POOL_ENABLED
        [FF_OWNER_POOL]=kwin_ff_pool_op(op),
#ifdef KWIN_FF_TRIO_ENABLED
        [FF_OWNER_THREAD]=kwin_ff_thread_op(op),
#endif
#endif
        [FF_OWNER_JOB]=kwin_ff_job_op(op),
        [FF_OWNER_TOKEN]=kwin_ff_token_op(op),
        [FF_OWNER_POLICY]=kwin_ff_policy_op(op),
        [FF_OWNER_IDENTITY]=kwin_ff_identity_op(op),
        [FF_OWNER_FILEMETA]=kwin_ff_filemeta_op(op),
        [FF_OWNER_FIND]=kwin_ff_find_op(op),
        [FF_OWNER_SCRATCH]=kwin_ff_scratch_op(op),
        [FF_OWNER_SRW]=kwin_ff_srw_op(op),
        [FF_OWNER_CS]=kwin_ff_cs_op(op),
        [FF_OWNER_PERSONALITY]=kwin_ff_personality_op(op),
        [FF_OWNER_REGISTRY]=kwin_ff_registry_op(op),
        [FF_OWNER_SEARCH]=kwin_ff_search_op(op),
        [FF_OWNER_BOOT]=kwin_ff_boot_op(op),
        [FF_OWNER_LOCAL]=kwin_ff_local_op(op),
        [FF_OWNER_CRT]=kwin_crtstrings_op(op),
        [FF_OWNER_CRTCONVERT]=kwin_crtconvert_op(op),
        [FF_OWNER_CRTARGS]=kwin_crtargs_op(op),
        [FF_OWNER_CRTTRANS]=kwin_crttrans_op(op),
        [FF_OWNER_CRTPOLICY]=kwin_crtpolicy_op(op),
        [FF_OWNER_CRTPATH]=kwin_crtpath_op(op),
        [FF_OWNER_CRTMATH]=kwin_crtmath_op(op),
        [FF_OWNER_CRTIO]=kwin_crtio_op(op),
        [FF_OWNER_CRTTIME]=kwin_crttime_op(op),
        [FF_OWNER_CRTLOCALE]=kwin_crtlocale_op(op),
        [FF_OWNER_CRTFMT]=kwin_crtfmt_op(op),
        [FF_OWNER_CRTINIT]=kwin_crtinit_op(op),
        [FF_OWNER_CRTENV]=kwin_crtenv_op(op),
        [FF_OWNER_SECTIONS]=kwin_ff_sections_op(op),
        [FF_OWNER_PSAPI]=kwin_ff_psapi_op(op),
        [FF_OWNER_PATHS]=kwin_ff_paths_op(op),
        [FF_OWNER_QUERY]=kwin_ff_query_op(op),
        [FF_OWNER_NLS]=kwin_nls_op(op),
        [FF_OWNER_WINRT]=kwin_winrt_op(op),
        [FF_OWNER_MESSAGE]=kwin_message_op(op),
        [FF_OWNER_TOPOLOGY]=kwin_topology_op(op),
        [FF_OWNER_DIAGNOSTICS]=kwin_diagnostics_op(op),
        [FF_OWNER_USAGE]=kwin_usage_op(op),
        [FF_OWNER_USEROBJECTS]=kwin_userobjects_op(op),
        [FF_OWNER_VERSION]=op>=KVER_GetFileVersionInfoSizeW && op<=KVER_VerQueryValueW,
    };
    enum kwin_ff_owner found=FF_NO_OWNER;
    for (u32 i=1;i<FF_OWNERS;++i) if (owns[i]) {
        if (found!=FF_NO_OWNER) return FF_NO_OWNER;
        found=(enum kwin_ff_owner)i;
    }
    return found;
}
/* False is a hard loader error. True + zero result is a missing provider.
 * Reject every collision, even two implementations returning the same VA. */
static inline bool kwin_ff_namespace_lookup(struct kwin_ff_namespace *n,const char *dll,
                                     const char *name,u16 ordinal,u64 *result) {
    if (!n || !n->owner || !result || !dll || n->reg.failed || n->reg.builtin!=kwf_builtin ||
        n->reg.route!=kwf_route || n->strings.owner!=n->owner || n->dirs.owner!=n->owner ||
        n->unwind.owner!=n->owner ||
        n->dirs.registry!=&n->reg || n->wait.owner!=n->owner || n->wait.handles!=&n->handles ||
#ifdef KWIN_FF_POOL_ENABLED
        n->pool.owner!=n->owner || n->pool.handles!=&n->handles || n->pool.reg!=&n->reg ||
#ifdef KWIN_FF_TRIO_ENABLED
        n->thread.owner!=n->owner || n->thread.handles!=&n->handles || n->thread.local!=&n->local ||
        n->thread.crt!=&n->crtstrings || n->thread.locale!=&n->crtlocale ||
#endif
#endif
        n->srw.owner!=n->owner || n->crtstrings.owner!=n->owner ||
        n->crtconvert.owner!=n->owner ||
        n->crtargs.owner!=n->owner ||
        n->crttrans.owner!=n->owner ||
        n->crtpolicy.owner!=n->owner ||
        n->crtpath.owner!=n->owner ||
        n->crtmath.owner!=n->owner ||
        n->crtio.owner!=n->owner ||
        n->crttime.owner!=n->owner ||
        n->crtlocale.owner!=n->owner ||
        n->crtfmt.owner!=n->owner ||
        n->crtinit.owner!=n->owner ||
        n->job.owner!=n->owner || n->job.handles!=&n->handles || n->job.crt!=&n->crtinit ||
        n->token.owner!=n->owner || n->token.handles!=&n->handles ||
        n->policy.owner!=n->owner || n->policy.handles!=&n->handles ||
        n->crtenv.owner!=n->owner ||
        n->cs.owner!=n->owner ||
        n->personality.owner!=n->owner ||
        n->registry.owner!=n->owner ||
        n->search.owner!=n->owner || n->search.reg!=&n->reg ||
        n->boot.owner!=n->owner ||
        n->local.owner!=n->owner ||
        n->sections.owner!=n->owner || n->sections.handles!=&n->handles ||
        n->psapi.owner!=n->owner || n->psapi.registry!=&n->reg ||
        n->paths.owner!=n->owner || n->query.owner!=n->owner || n->query.identity!=&n->identity ||
        n->identity.owner!=n->owner || n->identity.broker!=&n->handles ||
        n->filemeta.owner!=n->owner || n->filemeta.identity!=&n->identity ||
        n->find.owner!=n->owner || n->find.identity!=&n->identity ||
        n->scratch.owner!=n->owner || n->scratch.identity!=&n->identity ||
        n->identity.scratch!=&n->scratch.api ||
        n->nls.owner!=n->owner ||
        n->winrt.owner!=n->owner ||
        n->message.owner!=n->owner ||
        n->topology.owner!=n->owner ||
        n->diagnostics.owner!=n->owner ||
        n->usage.owner!=n->owner ||
        n->userobjects.owner!=n->owner ||
        n->handles.owner!=n->owner || n->versions.owner!=n->owner) return false;
    const u64 candidates[FF_OWNERS]={
        [FF_OWNER_CORE]=kwin_dll_resolve(&n->reg,dll,name,ordinal),
        [FF_OWNER_HANDLES]=kwin_ff_handles_import(&n->handles,dll,name,ordinal),
        [FF_OWNER_NT]=kwin_ntstrings_import(&n->strings,dll,name,ordinal),
        [FF_OWNER_DIRS]=kwin_ff_directories_import(&n->dirs,dll,name,ordinal),
        [FF_OWNER_WAIT]=kwin_ff_wait_import(&n->wait,dll,name,ordinal),
#ifdef KWIN_FF_POOL_ENABLED
        [FF_OWNER_POOL]=kwin_ff_pool_import(&n->pool,dll,name,ordinal),
#ifdef KWIN_FF_TRIO_ENABLED
        [FF_OWNER_THREAD]=kwin_ff_thread_import(&n->thread,dll,name,ordinal),
#endif
#endif
        [FF_OWNER_JOB]=kwin_ff_job_import(&n->job,dll,name,ordinal),
        [FF_OWNER_TOKEN]=kwin_ff_token_import(&n->token,dll,name,ordinal),
        [FF_OWNER_POLICY]=kwin_ff_policy_import(&n->policy,dll,name,ordinal),
        [FF_OWNER_UNWIND]=kwin_ff_unwind_import(&n->unwind,dll,name,ordinal),
        [FF_OWNER_IDENTITY]=kwin_ff_identity_import(&n->identity,dll,name,ordinal),
        [FF_OWNER_FILEMETA]=kwin_ff_filemeta_import(&n->filemeta,dll,name,ordinal),
        [FF_OWNER_FIND]=kwin_ff_find_import(&n->find,dll,name,ordinal),
        [FF_OWNER_SCRATCH]=kwin_ff_scratch_import(&n->scratch,dll,name,ordinal),
        [FF_OWNER_SRW]=kwin_ff_srw_import(&n->srw,dll,name,ordinal),
        [FF_OWNER_CS]=kwin_ff_cs_import(&n->cs,dll,name,ordinal),
        [FF_OWNER_PERSONALITY]=kwin_ff_personality_import(&n->personality,dll,name,ordinal),
        [FF_OWNER_REGISTRY]=kwin_ff_registry_import(&n->registry,dll,name,ordinal),
        [FF_OWNER_SEARCH]=kwin_ff_search_import(&n->search,dll,name,ordinal),
        [FF_OWNER_BOOT]=kwin_ff_boot_import(&n->boot,dll,name,ordinal),
        [FF_OWNER_LOCAL]=kwin_ff_local_import(&n->local,dll,name,ordinal),
        [FF_OWNER_CRT]=kwin_crtstrings_import(&n->crtstrings,dll,name,ordinal),
        [FF_OWNER_CRTCONVERT]=kwin_crtconvert_import(&n->crtconvert,dll,name,ordinal),
        [FF_OWNER_CRTARGS]=kwin_crtargs_import(&n->crtargs,dll,name,ordinal),
        [FF_OWNER_CRTTRANS]=kwin_crttrans_import(&n->crttrans,dll,name,ordinal),
        [FF_OWNER_CRTPOLICY]=kwin_crtpolicy_import(&n->crtpolicy,dll,name,ordinal),
        [FF_OWNER_CRTPATH]=kwin_crtpath_import(&n->crtpath,dll,name,ordinal),
        [FF_OWNER_CRTMATH]=kwin_crtmath_import(&n->crtmath,dll,name,ordinal),
        [FF_OWNER_CRTIO]=kwin_crtio_import(&n->crtio,dll,name,ordinal),
        [FF_OWNER_CRTTIME]=kwin_crttime_import(&n->crttime,dll,name,ordinal),
        [FF_OWNER_CRTLOCALE]=kwin_crtlocale_import(&n->crtlocale,dll,name,ordinal),
        [FF_OWNER_CRTFMT]=kwin_crtfmt_import(&n->crtfmt,dll,name,ordinal),
        [FF_OWNER_CRTINIT]=kwin_crtinit_import(&n->crtinit,dll,name,ordinal),
        [FF_OWNER_CRTENV]=kwin_crtenv_import(&n->crtenv,dll,name,ordinal),
        [FF_OWNER_SECTIONS]=kwin_ff_sections_import(&n->sections,dll,name,ordinal),
        [FF_OWNER_PSAPI]=kwin_ff_psapi_import(&n->psapi,dll,name,ordinal),
        [FF_OWNER_PATHS]=kwin_ff_paths_import(&n->paths,dll,name,ordinal),
        [FF_OWNER_QUERY]=kwin_ff_query_import(&n->query,dll,name,ordinal),
        [FF_OWNER_NLS]=kwin_nls_import(&n->nls,dll,name,ordinal),
        [FF_OWNER_WINRT]=kwin_winrt_import(&n->winrt,dll,name,ordinal),
        [FF_OWNER_MESSAGE]=kwin_message_import(&n->message,dll,name,ordinal),
        [FF_OWNER_TOPOLOGY]=kwin_topology_import(&n->topology,dll,name,ordinal),
        [FF_OWNER_DIAGNOSTICS]=kwin_diagnostics_import(&n->diagnostics,dll,name,ordinal),
        [FF_OWNER_USAGE]=kwin_usage_import(&n->usage,dll,name,ordinal),
        [FF_OWNER_USEROBJECTS]=kwin_userobjects_import(&n->userobjects,dll,name,ordinal),
        [FF_OWNER_VERSION]=kwin_version_import(&n->versions,dll,name,ordinal),
    };
    u64 found=0;
    for (u32 j=1;j<ARRAY_LEN(candidates);j++) {
        if (!candidates[j]) continue;
        u64 target=candidates[j];
        if (found || target<KWIN_THUNK_VA || target-KWIN_THUNK_VA>=KWIN_THUNK_BYTES ||
            (target-KWIN_THUNK_VA)%KWIN_THUNK_LEN ||
            !kwin_vm_check(n->owner,target,KWIN_THUNK_LEN,KWIN_VM_R|KWIN_VM_X) ||
            kwin_vm_check(n->owner,target,KWIN_THUNK_LEN,KWIN_VM_W)) return false;
        u64 op=KWIN_OP_LOW+(target-KWIN_THUNK_VA)/KWIN_THUNK_LEN;
        if ((u32)kwin_ff_owner_for(op)!=j) return false;
        found=target;
    }
    *result=found;
    return true;
}
/* Only a separately admitted, linked and sealed process can use this.
 * The current launcher attempt is pre-entry only. */
static inline bool kwin_ff_namespace_dispatch(struct kwin_ff_namespace *n,
        struct kwin_process *p,struct kwin_memory *memory,struct kwin_profile *profile,struct regs *r) {
    if (!n || !n->owner || !n->reg.linked || n->reg.failed || n->reg.builtin!=kwf_builtin ||
        n->reg.route!=kwf_route || !p || p->vm!=n->owner || !kwin_process_ready(p) ||
        !r || (r->cs&3)!=3) return false;
    u32 error=0;
#ifdef KWIN_FF_TRIO_ENABLED
    struct kwin_relay *relay=n->thread.relay;
#else
    struct kwin_relay *relay=NULL;
#endif
    switch (kwin_ff_owner_for(r->rax)) {
    case FF_OWNER_CORE:
        if (r->rax==KWF_ID_GetThreadId && r->rcx!=UINT64_MAX-1) {
            u64 a[12];
            u32 tid,code;
            if (!kwin_invoke_args(p->vm,r,1,a)) return false;
            error=kwin_ffh_thread_query(&n->handles,a[0],0x800,&tid,&code);
            r->rax=error?0:tid;
            return !error || kwin_process_write_error(p,error);
        }
        return kwf_service(&n->reg,p,memory,profile,r);
    case FF_OWNER_HANDLES: return kwin_ff_handles_call(&n->handles,p,r);
    case FF_OWNER_NT: return kwin_ntstrings_call(&n->strings,p,r);
    case FF_OWNER_DIRS: return kwin_ff_directories_call(&n->dirs,p,profile,r);
    case FF_OWNER_UNWIND: return kwin_ff_unwind_call(&n->unwind,p,r);
    case FF_OWNER_WAIT: return kwin_ff_wait_call(&n->wait,p,relay,r);
#ifdef KWIN_FF_POOL_ENABLED
    case FF_OWNER_POOL: return n->pool.handles==&n->handles && n->pool.reg==&n->reg &&
        kwin_ff_pool_call(&n->pool,p,r);
#ifdef KWIN_FF_TRIO_ENABLED
    case FF_OWNER_THREAD: return kwin_ff_thread_call(&n->thread,p,r);
#endif
#endif
    case FF_OWNER_JOB: return kwin_ff_job_call(&n->job,p,r);
    case FF_OWNER_TOKEN: return kwin_ff_token_call(&n->token,p,r);
    case FF_OWNER_POLICY: return kwin_ff_policy_call(&n->policy,p,memory,r);
    case FF_OWNER_IDENTITY: return kwin_ff_identity_call(&n->identity,p,r);
    case FF_OWNER_FILEMETA: return n->filemeta.identity==&n->identity && kwin_ff_filemeta_call(&n->filemeta,p,r);
    case FF_OWNER_FIND: return n->find.identity==&n->identity && kwin_ff_find_call(&n->find,p,r);
    case FF_OWNER_SCRATCH: return n->scratch.identity==&n->identity && kwin_ff_scratch_call(&n->scratch,p,r);
    case FF_OWNER_SRW: return kwin_ff_srw_call(&n->srw,p,relay,r);
    case FF_OWNER_CS: return kwin_ff_cs_call(&n->cs,p,relay,r);
    case FF_OWNER_PERSONALITY: return kwin_ff_personality_call(&n->personality,p,profile,r);
    case FF_OWNER_REGISTRY: return kwin_ff_registry_call(&n->registry,p,profile,r);
    case FF_OWNER_SEARCH: return n->search.reg==&n->reg && kwin_ff_search_call(&n->search,p,r);
    case FF_OWNER_BOOT: return kwin_ff_boot_call(&n->boot,p,memory,r);
    case FF_OWNER_LOCAL: return kwin_ff_local_call(&n->local,p,r);
    case FF_OWNER_CRTCONVERT: return kwin_crtconvert_call(&n->crtconvert,p,&n->crtstrings,r);
    case FF_OWNER_CRTARGS: return kwin_crtargs_call(&n->crtargs,p,&n->crtstrings,r);
    case FF_OWNER_CRTTRANS:
        if (!n->crtinit.flush_close &&
            !kwin_crtinit_streams(&n->crtinit,&n->crtio,kwin_crtio_flush_close)) return false;
        return kwin_crttrans_call(&n->crttrans,p,r);
    case FF_OWNER_CRTPOLICY:
        if (!n->crtinit.flush_close &&
            !kwin_crtinit_streams(&n->crtinit,&n->crtio,kwin_crtio_flush_close)) return false;
        /* fall through */
    case FF_OWNER_CRT: case FF_OWNER_CRTPATH:
        return kwin_crtpolicy_call(&n->crtpolicy,p,memory,r);
    case FF_OWNER_CRTMATH: return kwin_crtmath_call(&n->crtmath,p,&n->crtstrings,r);
    case FF_OWNER_CRTIO: return kwin_crtio_call(&n->crtio,p,&n->crtstrings,r);
    case FF_OWNER_CRTTIME: return kwin_crttime_call(&n->crttime,p,memory,&n->crtstrings,r);
    case FF_OWNER_CRTLOCALE: return kwin_crtlocale_call(&n->crtlocale,p,&n->crtstrings,r);
    case FF_OWNER_CRTFMT: return kwin_crtfmt_call(&n->crtfmt,p,&n->crtstrings,r);
    case FF_OWNER_CRTINIT:
        if (!n->crtinit.flush_close &&
            !kwin_crtinit_streams(&n->crtinit,&n->crtio,kwin_crtio_flush_close)) return false;
        return kwin_crtinit_call(&n->crtinit,p,r);
    case FF_OWNER_CRTENV: return kwin_crtenv_call(&n->crtenv,p,&n->crtstrings,r);
    case FF_OWNER_SECTIONS: return kwin_ff_sections_call(&n->sections,p,r);
    case FF_OWNER_PSAPI: return kwin_ff_psapi_call(&n->psapi,p,r);
    case FF_OWNER_PATHS: return kwin_ff_paths_call(&n->paths,p,r);
    case FF_OWNER_QUERY: return kwin_ff_query_call(&n->query,p,r);
    case FF_OWNER_NLS: return kwin_nls_call(&n->nls,p,r);
    case FF_OWNER_WINRT: return kwin_winrt_call(&n->winrt,p,r);
    case FF_OWNER_MESSAGE: return kwin_message_call(&n->message,p,memory,r);
    case FF_OWNER_TOPOLOGY: return kwin_topology_call(&n->topology,p,r);
    case FF_OWNER_DIAGNOSTICS: return kwin_diagnostics_call(&n->diagnostics,p,r);
    case FF_OWNER_USAGE: return kwin_usage_call(&n->usage,p,r,
        kwin_ffh_self_access(&n->handles,r->rcx,p->pid,0x1000));
    case FF_OWNER_USEROBJECTS: return kwin_userobjects_call(&n->userobjects,p,r);
    case FF_OWNER_VERSION: return kwin_version_call(&n->versions,p->vm,r,&error) &&
                             (!error || kwin_process_write_error(p,error));
    default: return false;
    }
}

/* A nested CRT/provider path must never swallow a latched heap failure. */
static inline bool kwin_ff_namespace_service(struct kwin_ff_namespace *n,
        struct kwin_process *p,struct kwin_memory *memory,struct kwin_profile *profile,struct regs *r) {
    return !kwin_memory_heap_failed(memory) && kwin_ff_namespace_dispatch(n,p,memory,profile,r) &&
           !kwin_memory_heap_failed(memory);
}
