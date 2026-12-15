/* Decode the first frame only, on a bounded heap, without stdio or threads. */
#include "gfx.h"
#define STBI_NO_STDIO
#define STBI_NO_THREAD_LOCALS
#define STBI_NO_SIMD
#define STBI_NO_LINEAR
#define STBI_NO_HDR
#define STBI_ONLY_PNG
#define STBI_ONLY_GIF
#define STBI_ONLY_JPEG
#define STBI_MAX_DIMENSIONS 2048
#define STBI_ASSERT(x) ((void)0)
#define STBI_MALLOC(n) kmalloc_try(n)
#define STBI_FREE(p) kfree(p)
static void *grow(void *p, size_t was, size_t size) {
    if (size > 24u << 20) return NULL;
    void *q = kmalloc_try(size);
    if (q) { if (p) memcpy(q, p, MIN(size, was)); kfree(p); }
    return q;
}
#define STBI_REALLOC_SIZED(p,was,size) grow(p,was,size)
#define STB_IMAGE_IMPLEMENTATION
#include <stb_image.h>

surf_t *web_decode(const void *bytes, int len, int budget) {
    int w, h, ch;
    if (!stbi_info_from_memory(bytes, len, &w, &h, &ch) || w <= 0 || h <= 0 || w > 2048 || h > 2048 || w * h > budget) return NULL;
    u8 *pixels = stbi_load_from_memory(bytes, len, &w, &h, &ch, 4);
    if (!pixels) return NULL;
    surf_t *img = w * h <= budget ? surf_new(w, h) : NULL;
    if (img) for (int i = 0; i < w * h; i++) {
        u8 *p = pixels + i * 4; int a = p[3];
        img->px[i] = col_mix(0xffffffff, RGB(p[0], p[1], p[2]), a);
    }
    kfree(pixels); return img;
}
