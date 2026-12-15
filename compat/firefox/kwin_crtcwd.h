/* Same immutable snapshot as Win32 GetCurrentDirectoryW. A private VM
 * startup profile has no SetCurrentDirectory or host-filesystem authority.
 * Never consult a guest-mutated PEB or a process-global static variable. */
#pragma once
#include "kwin_process.h"
static inline bool kwin_crt_cwd(const struct kwin_process *p,u16 out[261],u32 *length) {
    if (!p || !p->snapshot || !out || !length || !kwin_process_ready(p)) return false;
    const struct kwin_startup_layout *l=&p->layout;
    const u64 off=l->directory-l->teb;
    if (off>l->bytes || l->directory_bytes>l->bytes-off || l->directory_bytes<6 ||
        l->directory_bytes>522 || ((off|l->directory_bytes)&1)) return false;
    const u32 n=l->directory_bytes/2;
    const u32 count=n>3?n-1:n;
    memcpy(out,p->snapshot+off,l->directory_bytes);
    if (!((out[0]>='A' && out[0]<='Z') || (out[0]>='a' && out[0]<='z')) ||
        out[1]!=':' || out[2]!='\\' || (n>3 && out[count])) return false;
    for (u32 j=3;j<count;j++) if (!out[j]) return false;
    out[count]=0;
    *length=count;
    return true;
}
