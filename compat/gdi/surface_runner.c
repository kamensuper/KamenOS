/* Compile the same gate/VM/callback implementation with one additional
 * source-built test program. Keep all normal build objects unchanged. */
#define kwin_gui_lab kwin_signal_lab
#include "../../kernel/kwin_gui_lab.c"
#undef kwin_gui_lab
#include "kwin-surface/surface.h"
void kwin_gui_lab(void) {
    run_gui_fixture(kwin_surface_pe,sizeof kwin_surface_pe,"C:\\KamenOS\\Surface.exe",true,NULL,false);
}
