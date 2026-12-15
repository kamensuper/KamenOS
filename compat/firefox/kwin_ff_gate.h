/* A closed, in-kernel rehearsal using the five pinned KamenOS launcher
 * inputs. This is not a service, a launch grant, or a live CFG facility.
 * No executable/VM handle or entropy leaves this call. */
#pragma once
#include "kwin_ff_five.h"

enum kwin_gate_status {
    KWIN_GATE_ARGUMENT=1, KWIN_GATE_POLICY, KWIN_GATE_NO_ENTROPY,
    KWIN_GATE_MEMORY, KWIN_GATE_MAP, KWIN_GATE_INTEGRITY, KWIN_GATE_FRAME,
    KWIN_GATE_REHEARSED
};
struct kwin_gate_proof {
    uint32_t images,slots,checked,dispatched,denied,negative;
};

/* The supervisor authenticates files and stages them at the five agreed
 * bases before calling. The stages must be immutable and disjoint.
 * Operates on separate copies and a disposable fourth-level address space
 * that must NEVER become active. Use only in supervisor preflight, before
 * entry and outside a trap. Output is valid only on KWIN_GATE_REHEARSED.
 * This status proves frame handling on modeled input, not live enforcement. */
enum kwin_gate_status kwin_ff_gate_probe(const struct kwin_guard_input in[5],
                                         struct kwin_gate_proof *proof);
