/* Process-owned AMD64 runtime function tables for the signed five-image
 * Firefox profile. All addresses below are guest VAs except explicit const
 * pointers to the supervisor's immutable stage and process metadata. */
#pragma once
#include "kwin_ff_order.h"
#include "kwin_invoke.h"

enum { KU_BACKTRACE=0x310, KU_ADD_VEH=0x311, KU_REMOVE_VEH=0x312, KU_FILTER=0x313, KU_BREAK=0x314,
       KU_WER_ADD=0x315, KU_WER_REMOVE=0x316, KU_LOOKUP=0x3c9, KU_ADD=0x3ca, KU_VIRTUAL=0x3cb, KU_CAPTURE=0x3cc,
       KU_UNWIND_EX=0x3cd, KU_UNWIND=0x3ce, KU_RAISE=0x3cf, KU_RESUME=KU_RAISE };
#define KU_IMAGES 5u
#define KU_TABLES 8u
#define KU_ROWS 32u
struct ku_function { u32 first,limit,info; };
struct ku_module {
    const struct kwin_pe_plan *plan;
    const u8 *stage;
    u64 base;
    u32 pdata,count;
};
struct ku_table {
    u64 address;
    u32 count,module;
    struct ku_function rows[KU_ROWS];
};
/* Supervisor copies of x64 user structures, never pointers into guest data. */
struct ku_ctx {
    u64 home[6];
    u32 flags,mxcsr;
    u16 cs,ds,es,fs,gs,ss;
    u32 eflags;
    u64 debug[6],gpr[16],ip;
    u8 fx[512],extensions[464];
};
struct ku_record {
    u32 code,flags;
    u64 nested,pc;
    u32 n,pad;
    u64 args[15];
};
struct ku_dispatch {
    u64 pc,base,function,establisher,target_ip,context,handler,data,history;
    u32 index,pad;
};
#define KU_VECTORS 16u
struct ku_vector { u64 token,handler; };
enum ku_phase { KU_FRAME_PHASE=0, KU_VECTOR_PHASE, KU_TOP_PHASE };
struct ku_event {
    struct ku_ctx original,current,next;
    struct ku_record record;
    struct ku_dispatch dispatch;
    u64 stack,callback,frame,ip,value,context,history;
    u64 pending[KU_VECTORS];
    enum ku_phase phase;
    u32 steps,nvec,cursor;
    bool raising,awaiting,target,breakpoint;
};
typedef bool (*kwin_ff_eh_active)(void *ctx,const kwin_vm *owner,u64 module_base);
#define KU_WER_LIMIT 16u
struct ku_wer {
    u64 contexts[KU_WER_LIMIT];
    u32 count,status;
    bool allowed,pending;
};
struct kwin_ff_unwind {
    struct ku_wer wer;
    const kwin_vm *owner;
    const struct kwin_process *process;
    const struct kwin_five_guard *guard;
    struct ku_module image[KU_IMAGES];
    struct ku_table registered[KU_TABLES];
    u32 tables,rows,handlers,chained;
    struct ku_event event;
    kwin_ff_eh_active active;
    void *ctx;
    struct ku_vector vectors[KU_VECTORS];
    u64 filter,root_pc,root_sp;
    u32 status,nvec,serial;
    bool bound,leaf,duo,trio,moz,exe,terminal;
};
bool kwin_ff_unwind_open(struct kwin_ff_unwind *s,kwin_vm *vm);
/* Only for an admitted, sealed process. The trusted callback must verify
 * active CR3, TEB and exact module admission at every service or return. */
bool kwin_ff_unwind_arm(struct kwin_ff_unwind *s,void *ctx,kwin_ff_eh_active active);
/* Optional fixed main-driver root. entry_sp is the address of the
 * return word pushed by its immutable CALL, before the PE prologue. */
bool kwin_ff_unwind_boundary(struct kwin_ff_unwind *s,u64 pc,u64 entry_sp);
/* Digest of the out-of-process reporter from the authenticated release
 * catalogue. Never a pointer to a guest image or a user-supplied digest. */
bool kwin_ff_unwind_wer(struct kwin_ff_unwind *s,const u8 sha256[32]);
bool kwin_ff_unwind_exited(const struct kwin_ff_unwind *s,const kwin_vm *vm,u64 rip,u64 code);
/* Once after sealing. A failure invalidates this entire unpublished process.
 * Keep the order, plans, staging and VM alive and unchanged through teardown. */
bool kwin_ff_unwind_bind(struct kwin_ff_unwind *s,const struct kwin_ff_order *order);
bool kwin_ff_unwind_bind_leaf(struct kwin_ff_unwind *s,struct kwin_process *p,
                             const struct kwin_pe_plan *plan,const u8 *mapped_source,
                             const struct kwin_five_guard *guard);
bool kwin_ff_unwind_op(u64 op);
u64 kwin_ff_unwind_import(const struct kwin_ff_unwind *s,const char *dll,
                           const char *name,u16 ordinal);
bool kwin_ff_unwind_call(struct kwin_ff_unwind *s,struct kwin_process *p,struct regs *r);
bool kwin_ff_unwind_bind_duo(struct kwin_ff_unwind *s,struct kwin_process *p,
                            const struct kwin_dll_registry *r,const struct kwin_five_guard *g);
bool kwin_ff_unwind_bind_trio(struct kwin_ff_unwind *s,struct kwin_process *p,
                             const struct kwin_dll_registry *r,const struct kwin_five_guard *g);
bool kwin_ff_unwind_bind_moz(struct kwin_ff_unwind *s,struct kwin_process *p,
                             const struct kwin_dll_registry *r,const struct kwin_five_guard *g);

/* Separate live five-image registration only after authenticated normal
 * binding, private staging and sealing. No first instruction is performed. */
bool kwin_ff_unwind_bind_exe(struct kwin_ff_unwind *s,struct kwin_process *p,
                             const struct kwin_dll_registry *r,const struct kwin_five_guard *g);
