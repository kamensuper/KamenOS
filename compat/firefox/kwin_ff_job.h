/* One-process guest job administration, on the shared, typed handle broker.
 * Neither guest PIDs nor handles can ever select a host process. */
#pragma once
#include "kwin_ff_handles.h"
#include "kwin_crtinit.h"
enum kwin_ff_job_op {
    KFJ_CreateJobObjectW=0x2d3, KFJ_AssignProcessToJobObject,
    KFJ_SetInformationJobObject, KFJ_QueryInformationJobObject, KFJ_TerminateJobObject,
    KFJ_OpenProcess, KFJ_GetExitCodeProcess, KFJ_TerminateProcess,
    KFJ_InitializeProcThreadAttributeList, KFJ_UpdateProcThreadAttribute,
    KFJ_DeleteProcThreadAttributeList
};
#define KWIN_FF_ATTR_LISTS 8u
#define KWIN_FF_ATTR_ROWS 8u
struct kwin_ff_attr_item { u64 key,input,bytes; };
struct kwin_ff_attr_mirror {
    u32 capacity,used;
    u64 generation,reserved;
    struct kwin_ff_attr_item items[KWIN_FF_ATTR_ROWS];
};
struct kwin_ff_attr_list {
    u64 address;
    struct kwin_ff_attr_mirror mirror;
    u64 raw[KWIN_FF_ATTR_ROWS][2];
};
struct kwin_ff_attr_spec { u64 job; u16 machine; bool require_dep,require_static_code,deny_children; };
struct kwin_ff_job {
    kwin_vm *owner;
    struct kwin_ff_handles *handles;
    struct kwin_crtinit *crt;
    u64 generation;
    struct kwin_ff_attr_list lists[KWIN_FF_ATTR_LISTS];
};
bool kwin_ff_job_enable(struct kwin_ff_job *j,struct kwin_ff_handles *h,struct kwin_crtinit *crt);
bool kwin_ff_job_op(u64 op);
/* Revalidated snapshot, not launch authorization. A consumer MUST enforce
 * every returned requirement or refuse the entire child request. */
bool kwin_ff_job_attributes(struct kwin_ff_job *j,u64 addr,struct kwin_ff_attr_spec *result);
u64 kwin_ff_job_import(const struct kwin_ff_job *j,const char *dll,const char *name,u16 ordinal);
bool kwin_ff_job_call(struct kwin_ff_job *j,struct kwin_process *p,struct regs *r);
/* No process creation is performed here. No child admission while a job is
 * assigned until a supervisor supports inherited membership and limits. */
bool kwin_ff_job_allows_unattached_child(const struct kwin_ff_job *j);
