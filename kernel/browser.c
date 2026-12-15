/* Browser windows own their page, history and pending downloads. Network
   progress runs in the desktop loop even when a window is minimized. */
#include "desk.h"
#include "html.h"

#define HOME "http://frogfind.com/"
typedef struct { char url[URL_MAX]; int scroll; } visit_t;
typedef struct {
    win_t *win; page_t *page;
    web_t *request, *image;
    char address[URL_MAX], query[512], message[180], *body;
    visit_t history[32]; int pos, count, scroll, zoom, picture, pixels, status;
    bool plain, focus, fresh;
} browser_t;
static visit_t *here(browser_t *b) { return &b->history[b->pos]; }
static const char *home(void) { return !strncmp(cfg.homepage, "http://", 7) || !strncmp(cfg.homepage, "https://", 8) ? cfg.homepage : HOME; }
static void stop(browser_t *b) {
    web_free(b->request); b->request = NULL;
    web_free(b->image); b->image = NULL;
    b->win->tick_ms = 0;
}
static void release(browser_t *b) {
    stop(b);
    kfree(b->body); b->body = NULL;
    for (int i = 0; i < b->page->nimages; i++) if (b->page->images[i].surf) surf_free(b->page->images[i].surf);
    memset(b->page->images, 0, sizeof b->page->images); b->page->nimages = 0;
    b->pixels = 0; b->page->width = 0; b->page->count = 0;
}
static void closed(win_t *w) { browser_t *b = w->data; release(b); kfree(b->page); kfree(b); }
static void load(browser_t *b) {
    release(b);
    visit_t *v = here(b);
    b->scroll = v->scroll; b->win->focus = 0; b->message[0] = b->query[0] = 0;
    b->status = 0; b->fresh = true; b->focus = false; b->plain = false;
    strlcpy(b->address, v->url, sizeof b->address); win_set_title(b->win, "Web Browser");
    if (v->url[0] == '/') {
        u32 n; b->body = vfs_read_all(v->url, &n);
        if (!b->body) strlcpy(b->message, "Cannot read this file.", sizeof b->message);
    } else {
        b->request = web_start(v->url, false, true, 35);
        if (!b->request) strlcpy(b->message, "Not enough memory to open this page.", sizeof b->message);
    }
    b->win->tick_ms = 50; b->win->next_tick = 0; b->win->redraw = true;
}
static void navigate(browser_t *b, const char *value) {
    char dest[URL_MAX];
    while (*value == ' ') value++;
    if (!*value || !strcmp(value, "about:home")) value = home();
    if (*value == '/' || strstr(value, "://")) strlcpy(dest, value, sizeof dest);
    else if (!strchr(value, ' ') && (strchr(value, '.') || strchr(value, ':'))) {
        if (ksnprintf(dest, sizeof dest, "http://%s", value) >= URL_MAX) { notify("Address is too long"); return; }
    } else if (!url_query(dest, HOME, "q", value)) { notify("Search is too long"); return; }
    if (b->count) {
        here(b)->scroll = b->scroll;
        if (b->pos == ARRAY_LEN(b->history) - 1) memmove(b->history, b->history + 1, sizeof b->history - sizeof(visit_t));
        else b->pos++;
    }
    b->count = b->pos + 1; here(b)->scroll = 0;
    strlcpy(here(b)->url, dest, URL_MAX); load(b);
}
static void history(browser_t *b, int step) {
    if (b->pos + step < 0 || b->pos + step >= b->count) return;
    here(b)->scroll = b->scroll; b->pos += step; load(b);
}
static void layout(browser_t *b, int width) {
    page_t *p = b->page;
    html_layout(p, here(b)->url, b->body, b->plain, width, b->zoom);
    if (b->fresh) {
        b->fresh = false; strlcpy(b->query, p->value, sizeof b->query);
        b->focus = *p->field && !*b->query && !b->scroll;
        char title[192]; ksnprintf(title, sizeof title, "%s - Web Browser", *p->title ? p->title : here(b)->url);
        win_set_title(b->win, title);
    }
}
static void update(browser_t *b, int width) {
    web_t *w = b->request;
    if (w && w->done) {
        if (w->error) strlcpy(b->message, w->state, sizeof b->message);
        else {
            http_t *h = &w->response;
            b->status = h->status;
            strlcpy(here(b)->url, w->url, URL_MAX); strlcpy(b->address, w->url, URL_MAX);
            if (!strncmp(h->type, "image/", 6)) {
                surf_t *img = web_decode(w->data + h->header, h->length, 2048 * 2048);
                if (img) {
                    b->page->images[0] = (page_image_t){ .tried = true, .surf = img };
                    b->page->nimages = 1; strcpy(w->data, "<center><img src=''></center>");
                    b->body = w->data; w->data = NULL;
                } else strlcpy(b->message, "Unsupported or oversized image.", sizeof b->message);
            } else if (strlen(w->data + h->header) < (size_t)h->length) {
                strlcpy(b->message, "Binary file. Use curl -o in Terminal to save it.", sizeof b->message);
            } else {
                b->plain = !strncmp(h->type, "text/plain", 10) || strstr(h->type, "json");
                memmove(w->data, w->data + h->header, h->length + 1);
                b->body = w->data; w->data = NULL;
            }
        }
        web_free(w); b->request = NULL;
    }
    page_t *p = b->page;
    if (b->image && b->image->done) {
        web_t *im = b->image;
        if (!im->error && im->response.status == 200) {
            surf_t *s = web_decode(im->data + im->response.header, im->response.length, 3000000 - b->pixels);
            if (s) { p->images[b->picture].surf = s; b->pixels += s->w * s->h; p->width = 0; }
        }
        web_free(im); b->image = NULL;
    }
    if (b->body && (p->width != width || p->zoom != b->zoom)) layout(b, width);
    if (b->body && !b->image && here(b)->url[0] != '/') {
        for (int i = 0; i < p->nimages; i++) if (*p->images[i].url && !p->images[i].tried) {
            p->images[i].tried = true; b->picture = i;
            b->image = web_start(p->images[i].url, false, true, 12); break;
        }
    }
    b->win->tick_ms = b->request || b->image ? 60 : 0;
}
static void frame(win_t *w, ui_t *u) {
    browser_t *b = w->data; page_t *p = b->page;
    int W = u->W, H = u->H, width = MIN(820, W - 60);
    rect_t bar = R(149, 8, W - 221, 29), view = R(0, 45, W - 14, H - 71);
    update(b, width);
    bool busy = b->request || b->image;
    if (ui_key(u, 'l', MOD_CTRL)) { ui_focus(w, bar); b->address[0] = 0; b->focus = false; }
    bool back = ui_icon_button(u, R(7, 8, 30, 29), IC_BACK, NULL) | ui_key(u, K_LEFT, MOD_ALT);
    bool next = ui_button(u, R(41, 8, 30, 29), ">") | ui_key(u, K_RIGHT, MOD_ALT);
    bool reload = ui_icon_button(u, R(75, 8, 30, 29), busy ? IC_DELETE : IC_REFRESH, NULL) | ui_key(u, K_F5, 0) | ui_key(u, 'r', MOD_CTRL);
    bool start = ui_icon_button(u, R(109, 8, 30, 29), IC_HOME, NULL);
    bool go = ui_text(u, bar, b->address, sizeof b->address) | ui_button(u, R(W - 65, 8, 58, 29), "Go");
    if (back || next) { history(b, back ? -1 : 1); return; }
    if (go || start) { navigate(b, start ? home() : b->address); return; }
    if (reload || (busy && ui_key(u, 27, 0))) {
        if (busy) {
            stop(b); for (int i = 0; i < p->nimages; i++) p->images[i].tried = true;
            if (!b->body) strlcpy(b->message, "Stopped", sizeof b->message);
        } else { here(b)->scroll = b->scroll; load(b); }
        return;
    }
    if (ui_key(u, 'w', MOD_CTRL)) { win_close(w); return; }
    if (ui_key(u, '=', MOD_CTRL) || ui_key(u, '-', MOD_CTRL) || ui_key(u, '0', MOD_CTRL)) {
        b->zoom = u->ev.key == '0' ? 0 : CLAMP(b->zoom + (u->ev.key == '=' ? 2 : -2), -4, 8);
        if (b->body) layout(b, width);
    }
    if (u->ev.type == EV_WHEEL && !u->used) { b->scroll += u->ev.wheel * 60; u->used = true; }
    if (ui_key(u, K_PGDN, 0)) b->scroll += view.h - 36;
    if (ui_key(u, K_PGUP, 0)) b->scroll -= view.h - 36;
    if (!w->focus) {
        if (ui_key(u, K_DOWN, 0)) b->scroll += 30;
        if (ui_key(u, K_UP, 0)) b->scroll -= 30;
        if (ui_key(u, K_HOME, 0)) b->scroll = 0;
        if (ui_key(u, K_END, 0)) b->scroll = p->height;
    }
    if (b->body) ui_vscroll(u, R(W - 14, view.y, 14, view.h), &b->scroll, p->height, view.h);
    gfx_fill(u->s, view, 0xffffffff); surf_clip(u->s, view);
    const char *hover = NULL, *target = NULL; bool submit = false;
    if (!b->body) gfx_text_in(u->s, view, b->request ? b->request->state : b->message, ui_bold(), RGB(56,69,86), 0);
    else for (int i = 0; i < p->count; i++) {
        run_t *r = &p->run[i]; rect_t box = r->box;
        box.x += (view.w - width) / 2; box.y += view.y + 14 - b->scroll;
        if (box.y + box.h < view.y || box.y >= view.y + view.h) continue;
        const char *s = p->pool + r->text;
        bool over = u->hover && rect_has(view, u->mx, u->my) && rect_has(box, u->mx, u->my);
        if (r->href && over) {
            hover = p->pool + r->href; u->cursor = CUR_HAND;
            if (ui_clicked(u, box, 1)) target = hover;
            else if (ui_clicked(u, box, 2)) { clip_set(hover, strlen(hover)); notify("Link copied"); }
        }
        if (r->kind == RUN_RULE) gfx_fill(u->s, box, RGB(207,216,222));
        else if (r->kind == RUN_IMAGE) {
            surf_t *img = p->images[r->image].surf;
            if (img) gfx_scale(u->s, box, img, R(0,0,img->w,img->h));
            else gfx_text_in(u->s, box, s, u->f, RGB(90,104,119), 0);
        } else if (r->kind == RUN_TEXT) {
            gfx_text(u->s, box.x, box.y, s, r->font, r->ink);
            if (over && r->href) gfx_fill(u->s, R(box.x, box.y + box.h - 1, box.w, 1), r->ink);
        } else if (rect_in(box, view)) {
            if (r->kind == RUN_INPUT) {
                if (b->focus && !w->focus) ui_focus(w, box);
                b->focus = false; submit |= ui_text(u, box, b->query, sizeof b->query);
            } else submit |= ui_button(u, box, s);
        }
    }
    surf_unclip(u->s);
    char status[200];
    if (b->request) ksnprintf(status, sizeof status, "%s  |  %u KiB", b->request->state, b->request->received / 1024);
    else if (b->body) ksnprintf(status, sizeof status, "%s  |  %s%s%s", b->status ? (here(b)->url[4] == 's' ? "HTTPS" : "HTTP") : "Local file", here(b)->url, p->clipped ? " (shortened)" : "", b->image ? "  |  Loading images" : "");
    else strlcpy(status, "Ctrl+L to enter an address or search FrogFind", sizeof status);
    ui_label(u, R(9, H - 25, W - 108, 24), hover ? hover : status, -1);
    if (b->status) { char code[24]; ksnprintf(code, sizeof code, "%d", b->status); ui_label(u, R(W - 94, H - 25, 83, 24), code, 1); }
    if (submit) {
        char dest[URL_MAX];
        if (url_query(dest, p->action, p->field, b->query)) navigate(b, dest); else notify("Search is too long");
    } else if (target) navigate(b, target);
}
void browser_open(const char *arg) {
    browser_t *b = kmalloc_try(sizeof *b);
    if (!b) { notify("Not enough memory for the browser"); return; }
    memset(b, 0, sizeof *b); b->page = kmalloc_try(sizeof *b->page);
    if (!b->page) { kfree(b); notify("Not enough memory for the page"); return; }
    memset(b->page, 0, sizeof *b->page);
    win_t *w = win_create("Web Browser", IC_WEB, MIN(940, screen.w - 90), MIN(610, screen.h - 135), frame, b);
    if (!w) { kfree(b->page); kfree(b); return; }
    b->win = w; w->on_close = closed; w->min_w = 510; w->min_h = 245;
    navigate(b, arg && *arg ? arg : home());
}

static void net_frame(win_t *w, ui_t *u) {
    char buf[512]; net_info(buf, sizeof buf);
    gfx_icon(u->s, 18, 14, 32, IC_NET);
    ui_label_c(u, R(62, 14, u->W - 80, 32), "Ethernet", -1, cfg.win_fg, u->fb);
    ui_wrap(u, R(20, 58, u->W - 40, 185), buf, cfg.win_fg, u->f);
    if (ui_button(u, R(u->W - 108, u->H - 40, 94, 28), "Close") | ui_key(u, 27, 0)) win_close(w);
}
void network_open(const char *arg) {
    win_t *w = win_create("Network", IC_NET, 450, 292, net_frame, NULL);
    if (w) { w->tick_ms = 1000; w->flags |= WF_FIXED; win_center(w); }
}
