/* Compiled with the native Windows x64 TLS model. No handwritten GS
 * instructions, compiler runtime, Windows SDK or host headers needed. */
#include "native_tls.h"
extern const char __ImageBase;
__declspec(thread) static volatile RelayLocal instance = {
    &__ImageBase, RELAY_TLS_SEED, 0, {0,0,0,0}
};
__declspec(noinline) volatile RelayLocal *relay_local(void) { return &instance; }
