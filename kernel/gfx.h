/* KamenOS - 2D graphics: surfaces, anti-aliased shapes, UTF-8 text, icons, images */
#pragma once
#include "k.h"

typedef struct { int x, y, w, h; } rect_t;
typedef struct { u32 *px; int w, h; rect_t clip; } surf_t;
typedef struct font font_t;

enum { IC_LOGO, IC_FOLDER, IC_FILE, IC_TEXT, IC_IMAGE, IC_TERM, IC_SETTINGS, IC_EDITOR, IC_MONITOR, IC_CALC, IC_WEB, IC_DISK,
       IC_INFO, IC_COMPUTER, IC_TRASH, IC_HOME, IC_POWER, IC_NET, IC_GAME, IC_PALETTE, IC_CLOCK, IC_UP, IC_REFRESH, IC_NEWFOLDER,
       IC_SAVE, IC_SCRIPT, IC_WARN, IC_KEYBOARD, IC_MOUSE, IC_DISPLAY, IC_WINDOW, IC_PANEL, IC_USER, IC_DELETE, IC_OPEN, IC_NEWFILE,
       IC_BACK, IC_SEARCH, IC_VOLUME, IC_DESKTOP, IC_COUNT };
enum { FACE_SANS, FACE_SERIF, FACE_MONO };
enum { CUR_ARROW, CUR_IBEAM, CUR_SIZE_H, CUR_SIZE_V, CUR_SIZE_D1, CUR_SIZE_D2, CUR_MOVE, CUR_HAND, CUR_COUNT };

#define RGB(r, g, b) (0xFF000000u | ((u32)(r) << 16) | ((u32)(g) << 8) | (u32)(b))
static inline rect_t R(int x, int y, int w, int h) { return (rect_t){ x, y, w, h }; }
static inline bool rect_has(rect_t r, int x, int y) { return x >= r.x && y >= r.y && x < r.x + r.w && y < r.y + r.h; }
rect_t rect_isect(rect_t a, rect_t b);
rect_t rect_union(rect_t a, rect_t b);
static inline bool rect_empty(rect_t r) { return r.w <= 0 || r.h <= 0; }

u32 col_mix(u32 a, u32 b, int t);            /* t = 0..255, 0 -> a */
u32 col_light(u32 c, int amount);            /* amount -255..255 */
int col_luma(u32 c);
u32 col_hsv(int h, int s, int v);            /* h 0..359, s,v 0..255 */
void col_to_hsv(u32 c, int *h, int *s, int *v);

extern surf_t screen;                        /* the back buffer; composited, then presented */
struct limine_framebuffer;
void gfx_init(struct limine_framebuffer *fb);
void gfx_present(rect_t r);
void gfx_panic(const char *msg);
void gfx_set_filters(int brightness, int night, int gray);   /* brightness 20..100, night 0..100 */

surf_t *surf_new(int w, int h);
void surf_free(surf_t *s);
void surf_clip(surf_t *s, rect_t r);         /* intersects with the surface bounds */
void surf_unclip(surf_t *s);

void gfx_fill(surf_t *s, rect_t r, u32 c);
void gfx_fill_a(surf_t *s, rect_t r, u32 c, int alpha);
void gfx_vgrad(surf_t *s, rect_t r, u32 top, u32 bot);
void gfx_hgrad(surf_t *s, rect_t r, u32 left, u32 right);
void gfx_frame(surf_t *s, rect_t r, u32 c);
void gfx_line(surf_t *s, int x0, int y0, int x1, int y1, u32 c);
void gfx_rrect(surf_t *s, rect_t r, int radius, u32 top, u32 bot);          /* anti-aliased, vertical gradient */
void gfx_rrect_a(surf_t *s, rect_t r, int radius, u32 c, int alpha);
void gfx_rframe(surf_t *s, rect_t r, int radius, u32 c);
void gfx_bevel(surf_t *s, rect_t r, u32 light, u32 dark);
void gfx_shadow(surf_t *s, rect_t r, int size, int strength);               /* soft drop shadow around r */
void gfx_blit(surf_t *d, int dx, int dy, surf_t *src, rect_t sr);
void gfx_blit_a(surf_t *d, int dx, int dy, surf_t *src, rect_t sr, int alpha);  /* uses per-pixel alpha */
void gfx_scale(surf_t *d, rect_t dr, surf_t *src, rect_t sr);               /* bilinear */
void gfx_icon(surf_t *s, int x, int y, int size, int icon);
void gfx_icon_dim(surf_t *s, int x, int y, int size, int icon, int alpha);
void gfx_cursor(surf_t *s, int x, int y, int type, int scale, bool dark);
void gfx_cursor_box(int type, int scale, int *hx, int *hy, int *w, int *h);
void gfx_check(surf_t *s, int x, int y, int size, u32 c);
void gfx_arrow(surf_t *s, int cx, int cy, int size, int dir, u32 c);        /* dir: 0 up, 1 right, 2 down, 3 left */

font_t *font_get(int face, bool bold, int size);
int font_h(font_t *f);
int font_asc(font_t *f);
/* Kernel-only access to the actual raster atlas. IDs are one-based; 0
 * means missing. These are not SFNT glyph numbers or guest pointers. */
int font_slots(void);
int font_codepoint(int index);
int font_index(int codepoint);
void font_attributes(font_t *f,int *face,int *weight,int *pixels);
const u8 *font_raster(font_t *f,int index,int *width);
int text_w(font_t *f, const char *s);
int text_wn(font_t *f, const char *s, int bytes);
int text_fit(font_t *f, const char *s, int max_w);                           /* bytes that fit */
int gfx_text(surf_t *s, int x, int y, const char *str, font_t *f, u32 c);
int gfx_textn(surf_t *s, int x, int y, const char *str, int bytes, font_t *f, u32 c);
void gfx_text_in(surf_t *s, rect_t r, const char *str, font_t *f, u32 c, int align);   /* align -1/0/1, ellipsis */
int gfx_glyph(surf_t *s, int x, int y, int cp, font_t *f, u32 c);

surf_t *bmp_decode(const u8 *data, u32 len);
u8 *bmp_encode(surf_t *s, u32 *len);
