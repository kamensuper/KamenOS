/* One synchronous Win64 process. All pointers here are to kernel storage;
 * USER32 copies in/validates guest values before invoking this interface.
 * No object returned here is a native pointer or framebuffer address. */
#pragma once
#include <stdbool.h>
#include <stdint.h>

enum { KWG_WINDOWS = 8, KWG_DCS = 16, KWG_OBJECTS = 128 };
typedef bool (*kwg_post_fn)(uint64_t hwnd, uint32_t msg, uint64_t wp, uint64_t lp);

#define KWG_GEOMETRY_API 1
void kwg_style(uint64_t hwnd, uint32_t style);
bool kwg_focus(uint64_t hwnd);
bool kwg_client_origin(uint64_t hwnd, int32_t *x, int32_t *y);
void kwg_cursor(int32_t *x, int32_t *y);
bool kwg_outer(uint64_t hwnd, int32_t *left, int32_t *top, int32_t *right, int32_t *bottom);

/* Bind at process open. Unbind on EVERY exit, including faults/timeouts:
 * kwg_bind(NULL) detaches native callbacks and frees all retained surfaces. */
void kwg_bind(kwg_post_fn post);
struct kwin_vm;
void kwg_bind_vm(struct kwin_vm *vm);
void kwg_reset(void);
bool kwg_create(uint64_t hwnd, const uint16_t *title, int32_t x, int32_t y, int32_t w, int32_t h);
bool kwg_show(uint64_t hwnd, bool visible);
bool kwg_move(uint64_t hwnd, int32_t x, int32_t y, int32_t w, int32_t h);
bool kwg_title(uint64_t hwnd, const uint16_t *title);
void kwg_client(uint64_t hwnd, int32_t *w, int32_t *h);
void kwg_destroy(uint64_t hwnd);
uint64_t kwg_begin(uint64_t hwnd);
bool kwg_end(uint64_t hwnd, uint64_t hdc);
bool kwg_clip(uint64_t hwnd, uint64_t hdc, int32_t left, int32_t top, int32_t right, int32_t bottom);
/* One non-blocking Kamen desktop turn. No sleeping or calling guest code. */
void kwg_poll(void);
