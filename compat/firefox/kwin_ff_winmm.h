/* Process-private multimedia clock. KamenOS' time_ms() already has 1 ms
 * granularity; no guest can reprogram the hardware clock or other processes.
 * Native multimedia timestamp precision varies with outstanding requests. */
#pragma once
#include "kwin_ff_delay.h"
#include "kwin_process.h"
#include "kwin_crtbytes.h"
#define KFFD_PERIOD_MAX 1000u
#define KFFD_DEFAULT 16u
#define KFFD_NOCANDO 97u
struct kwin_ff_delay_clock {
    kwin_vm *owner;
    u64 last;
    u32 resolution;
    u32 demand[KFFD_PERIOD_MAX+1];
};
static inline u64 kwin_ff_winmm_import(const struct kwin_ff_delay_clock *c,
        const char *dll,const char *name,u16 ordinal) {
    static const struct kcrt_contract api[]={
        {"timeBeginPeriod","winmm.dll",KFD_BEGIN,1},
        {"timeEndPeriod","winmm.dll",KFD_END,1},
        {"timeGetTime","winmm.dll",KFD_TIME,0}
    };
    return c ? kcrt_import(api,ARRAY_LEN(api),c->owner,dll,name,ordinal) : 0;
}
static inline bool kwin_ff_winmm_call(struct kwin_ff_delay_clock *c,
        struct kwin_process *p,struct regs *r) {
    u64 a[12];
    if (!c || !c->owner || !p || p->vm!=c->owner || !kwin_process_ready(p) ||
        !c->resolution || c->resolution>KFFD_DEFAULT || !r || r->cs!=0x23 ||
        r->ss!=0x1b || r->vec!=0x80 || r->err ||
        (r->rax!=KFD_BEGIN && r->rax!=KFD_END && r->rax!=KFD_TIME) ||
        !kcrt_exact(c->owner,(u32)r->rax) ||
        !kwin_invoke_args(c->owner,r,r->rax==KFD_TIME?0:1,a)) return false;
    if (r->rax==KFD_TIME) {
        u64 now=time_ms();
        now-=now%c->resolution;
        /* Coarsening cannot roll back an already observed timestamp. */
        if (now>c->last) c->last=now;
        r->rax=(u32)c->last;
        return true;
    }
    const u32 n=(u32)a[0];
    const bool begin=r->rax==KFD_BEGIN;
    if (!n || n>KFFD_PERIOD_MAX ||
        (begin?c->demand[n]==UINT32_MAX:c->demand[n]==0)) {
        r->rax=KFFD_NOCANDO;
        return true;
    }
    if (begin) {
        ++c->demand[n];
        if (n<c->resolution) c->resolution=n;
    } else {
        --c->demand[n];
        while (c->resolution<KFFD_DEFAULT && !c->demand[c->resolution])
            ++c->resolution;
    }
    r->rax=0;
    return true;
}
