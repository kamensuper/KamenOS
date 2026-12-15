/* Private Win64 FILE objects and descriptors. The authenticated installation
 * is read-only. Standard streams of the GUI profile start unattached. */
#pragma once
#include "kwin_crtenv.h"
#include "kwin_crtfmt.h"
#include "kwin_ff_identity.h"
#define KWIN_CRTIO_APIS(X) \
    X(__acrt_iob_func             ,0x220,1,STDIO) \
    X(_fileno                     ,0x221,1,STDIO) \
    X(_get_osfhandle              ,0x222,1,STDIO) \
    X(_wfopen                     ,0x223,2,STDIO) \
    X(_fsopen                     ,0x224,3,STDIO) \
    X(_wfsopen                    ,0x225,3,STDIO) \
    X(freopen                     ,0x226,3,STDIO) \
    X(fclose                      ,0x227,1,STDIO) \
    X(fflush                      ,0x228,1,STDIO) \
    X(_lock_file                  ,0x229,1,FILESYSTEM) \
    X(_unlock_file                ,0x22a,1,FILESYSTEM) \
    X(_get_stream_buffer_pointers ,0x22b,4,STDIO) \
    X(setvbuf                     ,0x22c,4,STDIO) \
    X(fseek                       ,0x22d,3,STDIO) \
    X(_fseeki64                   ,0x22e,3,STDIO) \
    X(fgetpos                     ,0x22f,2,STDIO) \
    X(fsetpos                     ,0x230,2,STDIO) \
    X(fgetc                       ,0x231,1,STDIO) \
    X(fgetwc                      ,0x232,1,STDIO) \
    X(fread                       ,0x233,4,STDIO) \
    X(fgets                       ,0x234,3,STDIO) \
    X(ungetc                      ,0x235,2,STDIO) \
    X(ungetwc                     ,0x236,2,STDIO) \
    X(_write                      ,0x237,3,STDIO) \
    X(fputc                       ,0x238,2,STDIO) \
    X(fputwc                      ,0x239,2,STDIO) \
    X(fputs                       ,0x23a,2,STDIO) \
    X(fwrite                      ,0x23b,4,STDIO) \
    X(__stdio_common_vfprintf     ,0x23c,5,STDIO) \
    X(__stdio_common_vfwprintf_s  ,0x23d,5,STDIO) \
    X(AttachConsole               ,0x23e,1,KERNEL)
#define KIO_ID(name,id,argc,provider) KIO_##name=id,
enum kwin_crtio_op { KWIN_CRTIO_APIS(KIO_ID) };
#undef KIO_ID
#define KWIN_CRTIO_BASE UINT64_C(0x4e100000)
#define KWIN_CRTIO_COUNT 16u
#define KWIN_CRTIO_FILE 64u
struct kwin_crtio_bank;
struct kwin_crtio {
    kwin_vm *owner;
    struct kwin_crtio_bank *bank;
    const struct kwin_ff_identity *files;
    const struct kwin_crtenv *env;
    struct kwin_crtfmt *fmt;
};
bool kwin_crtio_enable(struct kwin_crtio *s,kwin_vm *vm,
                       const struct kwin_ff_identity *files,const struct kwin_crtenv *env,
                       struct kwin_crtfmt *fmt);
void kwin_crtio_release(struct kwin_crtio *s);
u64 kwin_crtio_import(const struct kwin_crtio *s,const char *dll,const char *name,u16 ordinal);
bool kwin_crtio_op(u64 op);
bool kwin_crtio_call(struct kwin_crtio *s,struct kwin_process *p,
                     struct kwin_crtstrings *crt,struct regs *r);
/* Bind after sealing via kwin_crtinit_streams. No external I/O or host FILE. */
bool kwin_crtio_flush_close(void *ctx,const kwin_vm *owner);

/* Optional diagnostic capture. Opt in BEFORE seal; never configured in
 * the ordinary GUI launcher. No host stdout, console or filesystem writes.
 * A trusted harness can inspect these private bytes until release. */
#define KWIN_CRTIO_CAPTURE 65536u
bool kwin_crtio_capture(struct kwin_crtio *s,u32 fd,bool binary);
bool kwin_crtio_collected(const struct kwin_crtio *s,const kwin_vm *owner,u32 fd,
                          const u8 **bytes,u32 *used);
