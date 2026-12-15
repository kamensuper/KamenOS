/* Private, opt-in Win64 process environment + bounded UTF-8 conversion. */
#pragma once
#include "kwin_process.h"

#define KWIN_PROFILE_APIS(X)                 \
    X(SetEnvironmentVariableW,   0x214)      \
    X(ExpandEnvironmentStringsW, 0x215)      \
    X(MultiByteToWideChar,       0x216)      \
    X(WideCharToMultiByte,       0x217)

#define KWIN_PROFILE_BASE     UINT64_C(0x4d000000)
#define KWIN_PROFILE_STRIDE   65536u
#define KWIN_PROFILE_BYTES    ((1u+KWIN_PROCESS_ENV_SLOTS)*KWIN_PROFILE_STRIDE)
#define KWIN_PROFILE_UNITS    (KWIN_PROFILE_STRIDE/2u)
#define KWIN_PROFILE_KEY      127u

struct kwin_profile;
/* Opt in once, after kwin_process_map with the same trusted request and
 * before seal. On failure abandon the VM. Close before process teardown. */
struct kwin_profile *kwin_profile_open(struct kwin_process *p,
                                       const struct kwin_startup_request *req);
void kwin_profile_close(struct kwin_profile *profile);
u32 kwin_profile_live_copies(const struct kwin_profile *profile);
/* Routes both the old process services and four new exports. This entry
 * validates the service thunk and Win64 stack arguments itself. Do not mix
 * with the original immutable-environment service in the same process. */
bool kwin_profile_call(struct kwin_profile *profile, struct regs *r);

/* Internal, serialized supervisor access only. The result belongs to this
 * process's private bank until the next update. Never return the pointer
 * to the guest or store it across calls. True with NULL = key absent. */
bool kwin_profile_lookup_private(const struct kwin_profile *s,const struct kwin_process *owner,
                                 const u16 *key,u32 length,const u16 **value,u32 *units);
