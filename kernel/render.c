/* TinyGL backend. The upstream library has one global context, owned by this
   window. Its 32-bit color buffer is a native KamenOS surface. */
#include "desk.h"
#include <GL/gl.h>
#include <zbuffer.h>

void *malloc(size_t size) { return kmalloc_try(size); }
void *calloc(size_t n, size_t size) {
    if (size && n > SIZE_MAX / size) return NULL;
    void *p = kmalloc_try(n * size);
    if (p) memset(p, 0, n * size);
    return p;
}
void free(void *p) { kfree(p); }
void exit(int status) { panic("TinyGL: invalid display list (%d)", status); }
void tgl_warning(const char *fmt, ...) { klog("TinyGL: %s", fmt); }
void tgl_trace(const char *fmt, ...) {}
void tgl_fixme(const char *fmt, ...) {}
void gl_fatal_error(char *fmt, ...) { panic("TinyGL: %s", fmt); }
double sin(double x) { double y; __asm__("fsin" : "=t"(y) : "0"(x)); return y; }
double cos(double x) { double y; __asm__("fcos" : "=t"(y) : "0"(x)); return y; }
double sqrt(double x) { double y; __asm__("sqrtsd %1,%0" : "=x"(y) : "x"(x)); return y; }
double fabs(double x) { return __builtin_fabs(x); }
double floor(double x) { return __builtin_floor(x); }
/* TinyGL's lighting uses pow on nonnegative intensities. */
double pow(double x, double y) {
    if (y == 0) return 1;
    if (x <= 0) return 0;
    double result;
    __asm__("fyl2x; fld %%st(0); frndint; fxch; fsub %%st(1),%%st; f2xm1; fld1; faddp; fscale; fstp %%st(1)"
            : "=t"(result) : "0"(x), "u"(y) : "st(1)");
    return result;
}

static win_t *window;
static surf_t *surface;
static ZBuffer *depth;
static int wire;
static bool paused;
static u64 previous;
static float angle;
static void gem(void) {
    static const float ring[8][2] = { {1,0},{.7071,.7071},{0,1},{-.7071,.7071},{-1,0},{-.7071,-.7071},{0,-1},{.7071,-.7071} };
    glClearColor(.065f, .09f, .15f, 1); glClear(GL_COLOR_BUFFER_BIT | GL_DEPTH_BUFFER_BIT);
    glMatrixMode(GL_MODELVIEW); glLoadIdentity(); glTranslatef(0, 0, -4);
    glRotatef(22, 1, 0, 0); glRotatef(angle, 0, 1, 0);
    glPolygonMode(GL_FRONT_AND_BACK, wire ? GL_LINE : GL_FILL);
    glBegin(GL_TRIANGLES);
    for (int i = 0; i < 8; i++) {
        int j = (i + 1) % 8; float v = i % 2 ? .76f : 1.f;
        glColor3f(.95f, .98f, 1); glVertex3f(0, 1.25f, 0);
        glColor3f(.16f, .68f*v, .9f*v); glVertex3f(ring[i][0], .18f, ring[i][1]);
        glColor3f(.36f, .87f*v, .8f*v); glVertex3f(ring[j][0], .18f, ring[j][1]);
        glColor3f(.34f, .18f, .72f); glVertex3f(0, -1.35f, 0);
        glColor3f(.2f, .56f*v, 1); glVertex3f(ring[j][0], .18f, ring[j][1]);
        glColor3f(.09f, .32f*v, .85f*v); glVertex3f(ring[i][0], .18f, ring[i][1]);
    }
    glEnd();
}
static void draw(win_t *w, ui_t *u) {
    if (w->minimized || (w->ws != wm_ws && !(w->flags & WF_ALLWS))) { w->tick_ms = 250; return; }
    if (ui_button(u, R(12, 372, 86, 28), paused ? "Resume" : "Pause") | ui_key(u, ' ', 0)) paused = !paused;
    ui_check(u, R(114, 372, 135, 28), "Wireframe", &wire);
    ui_label(u, R(250, 372, 274, 28), "TinyGL  /  Software rendering", 1);
    u64 now = time_ms();
    if (!paused) angle += (float)MIN(now - previous, 100) * .045f;
    if (angle > 360) angle -= 360;
    previous = now; w->tick_ms = paused ? 0 : 33;
    gem(); gfx_blit(u->s, 0, 0, surface, R(0, 0, surface->w, surface->h));
}
static void close_gl(win_t *w) {
    glClose(); ZB_close(depth); surf_free(surface); window = NULL;
}
void render_open(const char *arg) {
    if (window) { if (wm_valid(window)) wm_activate(window); return; }
    surface = surf_new(536, 360);
    depth = surface ? ZB_open(536, 360, ZB_MODE_RGBA, surface->px) : NULL;
    if (!depth) { if (surface) surf_free(surface); notify("Not enough memory for TinyGL"); return; }
    window = win_create("TinyGL", IC_LOGO, 536, 412, draw, NULL);
    if (!window) { ZB_close(depth); surf_free(surface); return; }
    glInit(depth); glViewport(0, 0, 536, 360); glEnable(GL_DEPTH_TEST);
    glMatrixMode(GL_PROJECTION); glLoadIdentity(); glFrustum(-.64, .64, -.43, .43, 1, 20);
    window->flags |= WF_FIXED; window->on_close = close_gl;
    paused = false; wire = 0; previous = time_ms(); win_center(window);
}
