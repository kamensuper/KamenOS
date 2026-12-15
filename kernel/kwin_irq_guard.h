/* One-shot timer-interruption witness for the two fixed CFG service gates.
 * The KamenOS x64 user trap sees only one active guest per CPU. Under TCG a
 * block interrupted before its first instruction may carry RFLAGS.RF into
 * the following INT80. Never accept RF directly from a service caller.
 * Verify the entire predicted register image from the supervisor's last
 * timer IRQ, including CR3, TEB, stack and next INT80, or leave it alone.
 * The existing CFG policy still validates the immutable stub, call/slot,
 * stack, target, privilege, owner, and exact 0x202 plus arithmetic flags.
 */
#pragma once
#include "k.h"
#define KIRQ_CHECK UINT64_C(0x60007000)
#define KIRQ_DISPATCH UINT64_C(0x60007020)
#define KIRQ_RF UINT64_C(0x10000)
struct kwin_irq_guard {
    struct regs expected;
    u64 cr3,teb;
    bool valid;
};
static inline void kwin_irq_guard_observe(struct kwin_irq_guard *s,const struct regs *r,
                                          u64 cr3,u64 teb) {
    *s=(struct kwin_irq_guard){0};
    if (!r || r->vec!=32 || r->err || !cr3 || !teb || r->cs!=0x23 || r->ss!=0x1b ||
        (r->rflags&~(KIRQ_RF|UINT64_C(0x8d5)))!=0x202) return;
    struct regs v=*r;
    switch (v.rip) {
    /* check: push rax; mov eax,0x410; int 80 */
    case KIRQ_CHECK:
    case KIRQ_CHECK+1:
    case KIRQ_CHECK+6:
        if (v.rip==KIRQ_CHECK) {
            if (v.rsp<8) return;
            v.rsp-=8;
        }
        if (v.rip==KIRQ_CHECK+6 && v.rax!=0x410) return;
        v.rax=0x410;
        v.rip=KIRQ_CHECK+8;
        break;
    /* dispatch: mov r11,rax; mov eax,0x411; int 80 */
    case KIRQ_DISPATCH:
    case KIRQ_DISPATCH+3:
    case KIRQ_DISPATCH+8:
        if (v.rip==KIRQ_DISPATCH) v.r11=v.rax;
        if (v.rip==KIRQ_DISPATCH+3 && v.r11!=v.rax) return;
        if (v.rip==KIRQ_DISPATCH+8 && v.rax!=0x411) return;
        v.rax=0x411;
        v.rip=KIRQ_DISPATCH+10;
        break;
    default:
        return;
    }
    v.rflags|=KIRQ_RF;
    v.vec=0x80;
    s->expected=v;
    s->cr3=cr3;
    s->teb=teb;
    s->valid=true;
}
static inline bool kwin_irq_guard_consume(struct kwin_irq_guard *s,struct regs *r,
                                          u64 cr3,u64 teb) {
    bool match=s->valid && r && cr3==s->cr3 && teb==s->teb &&
        !memcmp(&s->expected,r,sizeof *r);
    *s=(struct kwin_irq_guard){0};
    if (match) r->rflags&=~KIRQ_RF;
    return match;
}
