/* Private Firefox launcher: process-owned handle table. No cross-process sharing;
 * no pointers as handles; named objects, inheritance, kernel handles and
 * close-source duplication are unsupported, never silently approximated. */
#pragma once
#include "kwin_process.h"
#include "kwin_invoke.h"
#define KWIN_FFH_CAP 256u
#define KWIN_FFH_APIS(X) \
    X(NtClose,               0x376, 1) \
    X(NtDuplicateObject,     0x377, 7) \
    X(DuplicateHandle,       0x378, 7) \
    X(GetProcessHandleCount, 0x379, 2) \
    X(CreateEventW,          0x342, 4) \
    X(SetEvent,              0x343, 1) \
    X(SetHandleInformation,  0x351, 3) \
    X(CloseHandle,           0x364, 1)
#define KWIN_FFH_ID(name,id,count) KFFH_##name=id,
enum kwin_ffh_op { KWIN_FFH_APIS(KWIN_FFH_ID) };
#undef KWIN_FFH_ID
struct kwin_ffh_object {
    u16 refs,asset;
    u8 type;
    bool manual,signaled,armed;
    /* Supervised state shared by all duplicated handles and scrubbed on
     * final close. The user never supplies a pointer or a reference count. */
    u32 count,limit,holder;
    u64 due_us,period_us;
    /* A seek position belongs to the file object, not to one handle. */
    u64 cursor;
    /* KFFH_TEMP: requested data/delete access and allowed sharing. */
    u8 use_mask,share_mask;
    /* Job-only: pinned object slot + 1 and opaque completion key. */
    u16 port_slot;
    u64 completion_key;
};
struct kwin_ffh_handle { u32 number,rights; u16 slot,flags; };
#define KWIN_FFH_PORTS 8u
#define KWIN_FFH_PACKETS 32u
struct kwin_ffh_packet { u64 key,over,when; u32 bytes; };
struct kwin_ffh_port {
    bool active;
    u32 head,count;
    struct kwin_ffh_packet ring[KWIN_FFH_PACKETS];
};
struct kwin_ff_handles {
    kwin_vm *owner;
    u32 active;
    struct kwin_ffh_object objects[KWIN_FFH_CAP];
    struct kwin_ffh_handle handles[KWIN_FFH_CAP];
    struct kwin_ffh_port ports[KWIN_FFH_PORTS];
    u16 assigned_job; /* zero or slot + 1; owned by the current process */
};

/* Enable on a zeroed, supervisor-only context with RX gates already installed.
 * Always release before destroying the owning VM. One CPU; all mutation is
 * serialized by the supervisor. There are no userspace backing pointers. */
bool kwin_ff_handles_enable(struct kwin_ff_handles *s,kwin_vm *vm);
void kwin_ff_handles_release(struct kwin_ff_handles *s);
u64 kwin_ff_handles_import(const struct kwin_ff_handles *s,const char *dll,
                           const char *name,u16 ordinal);
bool kwin_ff_handles_op(u64 op);
bool kwin_ff_handles_call(struct kwin_ff_handles *s,struct kwin_process *p,struct regs *r);
/* Internal event consume primitive, not a blocking wait implementation;
 * success returns the event result via signaled. */
u32 kwin_ff_event_access(const struct kwin_ff_handles *s,u64 handle);
bool kwin_ffh_file_open(struct kwin_ff_handles *s,u16 asset_index,u32 rights,u64 *handle);
bool kwin_ffh_file_open_read(struct kwin_ff_handles *s,u16 asset_index,u64 *handle);
u32 kwin_ffh_file_access(struct kwin_ff_handles *s,u64 handle,struct kwin_ffh_object **result);
bool kwin_ffh_file_lookup(const struct kwin_ff_handles *s,u64 handle,u16 *index);
bool kwin_ff_event_try(struct kwin_ff_handles *s,u64 handle,bool *signaled);

/* Internal pagefile sections. Object indices, never addresses, are bound to
 * the owning VM's reserved section pool. The view owner also pins each slot
 * until unmap, independently of the handle reference count. */
bool kwin_ffh_section_live(const struct kwin_ff_handles *s,u16 section);
bool kwin_ffh_section_open(struct kwin_ff_handles *s,u16 section,u32 rights,u64 *handle);
bool kwin_ffh_section_lookup(const struct kwin_ff_handles *s,u64 handle,u16 *index,u32 *rights);

enum kwin_ffh_kind { KFFH_EVENT=1, KFFH_INSTALL_FILE=2, KFFH_SECTION=3,
                     KFFH_TIMER=4, KFFH_MUTEX=5, KFFH_SEMAPHORE=6, KFFH_PORT=7,
                     KFFH_JOB=8, KFFH_PROCESS=9, KFFH_TOKEN=10, KFFH_THREAD=11, KFFH_TEMP=12 };
/* No thread handles refer to host scheduler objects. Only local supervised
 * threads may be represented, with immutable TID and non-recycled handles. */
#define KFFH_THREAD_CONTEXT UINT32_C(0x00000008)
#define KFFH_THREAD_ACCESS UINT32_C(0x0010084a)
u32 kwin_ffh_thread_open(struct kwin_ff_handles *s,u32 tid,u32 rights,u64 *result);
u32 kwin_ffh_thread_query(const struct kwin_ff_handles *s,u64 handle,u32 needed,
                          u32 *tid,u32 *status);
bool kwin_ffh_thread_complete(struct kwin_ff_handles *s,const struct kwin_process *p,u32 status);
u32 kwin_ffh_token_open(struct kwin_ff_handles *s,u64 process,u32 pid,u32 rights,u64 output);
u32 kwin_ffh_token_query(const struct kwin_ff_handles *s,u64 handle,u32 pid);
/* A trusted paired scheduler may publish just the two lifecycle handles.
 * These are never usable for memory, code, token or context operations. */
u32 kwin_ffh_child_pair(struct kwin_ff_handles *,u32 pid,u32 tid,u64 out[2]);
bool kwin_ffh_child_finish(struct kwin_ff_handles *,u32 pid,u32 tid,u32 status);
u32 kwin_ffh_self_open(struct kwin_ff_handles *s,u32 pid,u32 rights,u64 *handle);
u32 kwin_ffh_self_access(const struct kwin_ff_handles *s,u64 handle,u32 pid,u32 rights);
u32 kwin_ffh_job_open(struct kwin_ff_handles *s,u64 *handle);
u32 kwin_ffh_job_access(struct kwin_ff_handles *s,u64 handle,u32 rights,
                         struct kwin_ffh_object **result);
u32 kwin_ffh_job_bind(struct kwin_ff_handles *s,u64 job_id,u64 port_id,u64 key,u64 now);
u32 kwin_ffh_job_assign(struct kwin_ff_handles *s,u64 job_id,u64 process,u32 pid,u64 now);
u32 kwin_ffh_port_open(struct kwin_ff_handles *s,u64 *handle);
u32 kwin_ffh_port_access(struct kwin_ff_handles *s,u64 handle,struct kwin_ffh_port **result);
u32 kwin_ffh_port_post(struct kwin_ff_handles *s,u64 handle,u32 bytes,u64 key,u64 over,u64 now);
/* Private synchronous wait broker only: requests are validated in the
 * supervisor, and every lookup rechecks kind, owner and required rights. */
u32 kwin_ffh_sync_open(struct kwin_ff_handles *s,const struct kwin_ffh_object *spec,
                       u32 rights,u64 *result);
u32 kwin_ffh_sync_access(struct kwin_ff_handles *s,u64 handle,u32 needed,u8 kind,
                         struct kwin_ffh_object **result);
/* Supervisor-only, actual live object facts. index is NOT a guest handle. */
bool kwin_ffh_describe(const struct kwin_ff_handles *s,u64 handle,u16 *kind,
                        u16 *index,u32 *rights,u16 *flags);

/* Trusted CRT owner release only. Reject non-files, metadata-only handles,
 * and handles with HANDLE_FLAG_PROTECT_FROM_CLOSE. */
bool kwin_ffh_file_close_read(struct kwin_ff_handles *s,u64 handle);

/* Private-file object storage is owned by the process scratch mount.
 * Closing the last handle retires the shared cursor, not the file. */
u32 kwin_ffh_temp_open(struct kwin_ff_handles *,u16 asset,u32 rights,u32 share,u64 *result);
u32 kwin_ffh_temp_access(struct kwin_ff_handles *,u64 handle,u32 needed,
                          struct kwin_ffh_object **result);
u32 kwin_ffh_temp_close(struct kwin_ff_handles *,u64 handle);
