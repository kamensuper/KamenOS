/* CRT-free PE fixture: real directory #9, PE32+ VAs, compiler-generated
 * GS access to the primary thread's static TLS array, no private interfaces. */
#pragma once
#include "trace.h"
#include <intrin.h>
typedef struct {
    const IMAGE_DOS_HEADER *owner;
    DWORD seed, count, zero[4];
} Store;

extern PIMAGE_TLS_CALLBACK const events[];
volatile DWORD _tls_index=TLS_OUT_OF_INDEXES;
__attribute__((section(".tls"),aligned(64),used))
static volatile Store initial={&__ImageBase,SEED,0,{0}};
const IMAGE_TLS_DIRECTORY64 _tls_used={
    .StartAddressOfRawData=(ULONGLONG)&initial,
    .EndAddressOfRawData=(ULONGLONG)&initial.zero[0],
    .AddressOfIndex=(ULONGLONG)&_tls_index,
    .AddressOfCallBacks=(ULONGLONG)&events,
    .SizeOfZeroFill=sizeof initial.zero,
    .Characteristics=IMAGE_SCN_ALIGN_64BYTES
};

static Store *local(void) {
    Store **slots=(Store **)__readgsqword(0x58);
    DWORD i=_tls_index;
    if (!slots || i>=128) return NULL;
    Store *s=slots[i];
    if (!s || ((ULONG_PTR)s&63u) || s==&initial || s->owner!=&__ImageBase ||
        s->seed!=SEED || initial.owner!=&__ImageBase || initial.seed!=SEED ||
        initial.count || initial.zero[0]) return NULL;
    return s;
}
static BOOL pristine(Store *s) {
    return s && !s->count && !s->zero[0] && !s->zero[1] && !s->zero[2] && !s->zero[3];
}
