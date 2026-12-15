#include "win_user32_display.h"
#include "desk.h"

void kwu_read_display(kwu_display *out) {
    rect_t work = wm_workarea();
    int hx, hy, width, height;
    gfx_cursor_box(CUR_ARROW, cfg.cursor_scale, &hx, &hy, &width, &height);
    *out = (kwu_display){
        .width = screen.w, .height = screen.h,
        .work_x = work.x, .work_y = work.y, .work_w = work.w, .work_h = work.h,
        .border = cfg.border_w, .caption = cfg.title_h,
        .cursor_w = width, .cursor_h = height, .double_click_ms = (u32)cfg.dbl_ms,
        .swap_mouse = cfg.left_handed != 0
    };
}
