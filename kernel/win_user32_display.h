/* Native desktop geometry for the single-display USER32 adapter. All values
 * are copied; neither the desktop config nor a framebuffer pointer escapes. */
#pragma once
#include "k.h"

typedef struct {
    i32 width, height;
    i32 work_x, work_y, work_w, work_h;
    i32 border, caption, cursor_w, cursor_h;
    u32 double_click_ms;
    bool swap_mouse;
} kwu_display;

void kwu_read_display(kwu_display *out);
