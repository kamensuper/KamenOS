/* Shared data layout for the Clang/MS ABI and MinGW translation units. */
#pragma once
typedef struct {
    const void *module;
    unsigned seed, count, zero[4];
} RelayLocal;
#define RELAY_TLS_SEED 0x2ad7715bu
volatile RelayLocal *relay_local(void);
