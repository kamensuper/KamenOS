/* CRT adapters for the optional, process-private RAM profile. Only the
 * broker's trusted context can supply this API. Omission retains the
 * authenticated read-only install and detached stream behaviour. */
#pragma once
#include "kwin_ff_scratch_api.h"
static inline i32 kcrt_fs_errno(u32 winerr) {
    switch (winerr) {
    case 2: case 3: return 2;  /* ENOENT */
    case 4: return 24;          /* EMFILE */
    case 5: case 32: return 13; /* EACCES */
    case 6: return 9;           /* EBADF */
    case 8: return 12;          /* ENOMEM */
    case 17: return 18;         /* EXDEV */
    case 80: case 183: return 17; /* EEXIST */
    case 112: return 28;        /* ENOSPC */
    case 145: return 41;        /* ENOTEMPTY */
    case 206: return 38;        /* ENAMETOOLONG */
    case 267: return 20;        /* ENOTDIR */
    default: return 22;
    }
}
