#pragma once
#include <stdint.h>
uint32_t net_random(void);
void panic(const char *, ...) __attribute__((noreturn));
#define LWIP_RAND() net_random()
#define LWIP_PLATFORM_DIAG(x) do {} while (0)
#define LWIP_PLATFORM_ASSERT(x) panic("lwIP: %s", x)
#define LWIP_NO_CTYPE_H 1
