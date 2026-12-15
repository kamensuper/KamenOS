/* KamenOS: import binding for the controlled Win64 console diagnostic. */
#pragma once

/* Shared by the binder and the relocation-free CPL3 assembly in kwin_bridge.S.
 * Each offset is an offset in ONE user RX page, never a kernel symbol address. */
#define KWIN_BRIDGE_VA          0x60000000
#define KWIN_BRIDGE_BYTES       4096
#define KWIN_GETSTD_OFF         0x00
#define KWIN_WRITEFILE_OFF      0x40
#define KWIN_EXITPROCESS_OFF    0xc0

#ifndef __ASSEMBLER__
#include "kwin_pe.h"

enum kwin_bind_status {
    KWIN_BIND_OK = 0, KWIN_BIND_ARGUMENT, KWIN_BIND_BOUNDS, KWIN_BIND_DESCRIPTOR,
    KWIN_BIND_DLL, KWIN_BIND_SYMBOL, KWIN_BIND_ORDINAL, KWIN_BIND_THUNK,
    KWIN_BIND_ALIAS, KWIN_BIND_LIMIT, KWIN_BIND_COLLISION
};

/* Read-only source bytes, NOT callable as kernel functions. When imports are
 * present, COPY into a fresh user RX page at KWIN_BRIDGE_VA before entry. */
extern const uint8_t kwin_bridge_page[KWIN_BRIDGE_BYTES];

/* Input: kwin_pe_check_start-approved plan, separate writable staging buffer
 * from kwin_pe_stage at image_base, before publication or final page mapping.
 * No imports: no-op. On failure not one byte is written. On success only the
 * non-null IAT entries change. No dynamic DLL search, TLS or ordinal imports. */
enum kwin_bind_status kwin_bind(const struct kwin_pe_plan *p, uint8_t *image,
                                size_t image_bytes);
const char *kwin_bind_strerror(enum kwin_bind_status status);
#endif
