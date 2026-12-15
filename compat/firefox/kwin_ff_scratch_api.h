/* Supervisor-only optional file volume. This header deliberately introduces
 * no link dependency for isolated read-only launcher or CRT test builds. */
#pragma once
#include "kwin_ff_handles.h"

#define KFS_OUTSIDE UINT32_MAX  /* not beneath the private profile mount */
#define KFS_READ 1u             /* FILE_READ_DATA */
#define KFS_WRITE 2u            /* FILE_WRITE_DATA */
#define KFS_APPEND 4u           /* FILE_APPEND_DATA */
#define KFS_GETATTR 0x80u
#define KFS_SETATTR 0x100u
#define KFS_DELETE 0x10000u

struct kwin_ff_scratch_api {
    void *ctx;
    /* Inputs are trusted supervisor copies, not guest or host addresses.
     * Absolute NUL-terminated UTF16 paths, maximum 259 code units. Win32
     * sharing mask (0..7), creation disposition (1..5), and error codes.
     * Return KFS_OUTSIDE only when this mount does not own the path. */
    u32 (*open)(void *ctx,const u16 *path,u32 access,u32 share,u32 disposition,u64 *handle);
    /* View cursor is the shared handle object's cursor. Data remains valid
     * only until the next content mutation. NULL bytes for empty files or
     * when KFS_READ is not explicitly requested. */
    u32 (*view)(void *ctx,u64 handle,u32 needed,struct kwin_ffh_object **file,
                const u8 **bytes,u32 *size);
    u32 (*write)(void *ctx,u64 handle,const u8 *data,u32 length,bool append);
    u32 (*close)(void *ctx,u64 handle);
    u32 (*remove)(void *ctx,const u16 *path,bool directory);
    u32 (*rename)(void *ctx,const u16 *source,const u16 *target);
    /* Remaining callbacks are internal Win32 dispatch and query hooks. */
    bool (*intercept)(void *ctx,struct kwin_process *p,struct regs *r,
                      const u64 args[12],bool *handled);
    const u16 *(*name)(void *ctx,u16 asset);
    u32 (*times)(void *ctx,u64 handle,const u64 *creation,const u64 *access,const u64 *write);
    u32 (*truncate)(void *ctx,u64 handle,u64 size);
    u32 (*dispose)(void *ctx,u64 handle,bool remove);
};
