/* Isolated Win64 GDI test only. Use the existing checked fixture loader,
 * including its bitmap mapping, not the signed Firefox profile. */
#define kwin_gui_lab unused_signal_entry
#include "../../../kernel/kwin_gui_lab.c"
#undef kwin_gui_lab

void kwin_gui_lab(void) {
    run_gui_fixture(kwin_gui_pe,sizeof kwin_gui_pe,"C:\\KamenOS\\RasterCaps.exe",true,NULL,false);
}
