#pragma once
#include "gfx.h"
#include "web.h"

enum { RUN_TEXT, RUN_RULE, RUN_INPUT, RUN_SUBMIT, RUN_IMAGE };
typedef struct {
    rect_t box;
    int text, href, kind, image;
    font_t *font;
    u32 ink;
} run_t;
typedef struct { char url[URL_MAX]; surf_t *surf; bool tried; } page_image_t;
typedef struct {
    char pool[512 * 1024], title[160], action[URL_MAX], field[64], value[512];
    run_t run[12288];
    page_image_t images[8];
    int used, count, nimages, width, height, zoom;
    bool clipped;
} page_t;
void html_layout(page_t *page, const char *url, const char *body, bool plain, int width, int zoom);
surf_t *web_decode(const void *data, int len, int budget);
