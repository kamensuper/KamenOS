/* Delay import metadata for ordinary PE32+ images, never host addresses.
 * A table's first/count pair indexes the shared slot list. Use a heap
 * workspace, not a kernel-stack object. No code executes during inspection. */
#pragma once
#include "../dll/kwin_link.h"
#define KWIN_DELAY_MAX_TABLES KWIN_LINK_MAX_MODULES
#define KWIN_DELAY_MAX_SLOTS KWIN_LINK_MAX_IMPORTS
enum kwin_delay_status {
    KWIN_DELAY_OK,KWIN_DELAY_ARGUMENT,KWIN_DELAY_POLICY,KWIN_DELAY_DIRECTORY,
    KWIN_DELAY_DESCRIPTOR,KWIN_DELAY_NAME,KWIN_DELAY_LOOKUP,KWIN_DELAY_TARGET,
    KWIN_DELAY_OVERLAP,KWIN_DELAY_LIMIT
};
struct kwin_delay_table {
    uint32_t dll,handle,iat,lookup,first,count;
};
struct kwin_delay_slot {
    uint32_t name,initial; /* name RVA (without hint), initial local stub RVA */
    uint16_t ordinal,hint;
};
struct kwin_delay_plan {
    uint32_t tables,slots,ordinals;
    struct kwin_delay_table table[KWIN_DELAY_MAX_TABLES];
    struct kwin_delay_slot slot[KWIN_DELAY_MAX_SLOTS];
};

/* Input: validated PE plan and corresponding disjoint, relocated staging
 * image, not raw file bytes. Inspect ONLY directory 13; successful inspection
 * never authorizes other startup requirements. Failure invalidates output. */
enum kwin_delay_status kwin_delay_inspect(const struct kwin_pe_plan *p,
    const uint8_t *image,size_t length,uint64_t mapped_base,struct kwin_delay_plan *out);

/* More restrictive opt-in lab policy. Call after ordinary import binding and
 * before mapping the fixed trusted client. Existing EXE startup gates retain
 * their rejection of all delay imports. */
enum kwin_delay_status kwin_delay_main(const struct kwin_pe_plan *p,
    const uint8_t *image,size_t length,uint64_t mapped_base,struct kwin_delay_plan *out);
const char *kwin_delay_error(enum kwin_delay_status status);
