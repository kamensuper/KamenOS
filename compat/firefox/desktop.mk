# Optional, authenticated EXE launch after the native compositor starts.
# This is not KWIN_GUI (the independent fixed diagnostic profile).
KWIN_FF_GUI ?= 0
KWIN_FF_GDI ?= 0
ifneq (,$(filter-out 0 1,$(KWIN_FF_GUI) $(KWIN_FF_GDI)))
$(error KWIN_FF_GUI and KWIN_FF_GDI require 0 or 1)
endif
ifeq ($(KWIN_FIREFOX),1)
ifeq ($(KWIN_FF_GDI),1)
ifneq ($(KWIN_FF_GUI),1)
$(error The raster bridge requires the signed post-desktop profile)
endif
endif
ifeq ($(KWIN_FF_GUI),1)
ifneq ($(KWIN_FF_EXE),1)
$(error Post-desktop support requires the signed five-image EXE profile)
endif
FF_UI_DEFINE := -DKWIN_FF_GUI_ENABLED
FF_UI_OBJ := build/kwin-browser/kwin_ff_ui.o
ifeq ($(KWIN_FF_GDI),1)
FF_UI_DEFINE += -DKWIN_FF_GDI_ENABLED
FF_UI_OBJ += build/kwin-browser/kwin_ff_gdi.o
endif
$(FF_UI_OBJ): build/kwin-browser/%.o: compat/firefox/%.c $(wildcard compat/firefox/*.h kernel/*.h)
	@mkdir -p $(@D)
	$(CC) $(CFLAGS) -Werror -c $< -o $@
OBJ += $(FF_UI_OBJ)
build/kamenos.elf: $(FF_UI_OBJ)
endif
# Track both directions. A stale desktop object must not activate USER32 in
# the isolation profile after a GUI build made from this same directory.
ifeq ($(KWIN_FF_EXE),1)
FF_UI_CLIENTS := build/main.o build/kwin-browser/kwin_ff_exe.o build/kwin-browser/kwin_ff_late.o
$(FF_UI_CLIENTS) $(FF_UI_OBJ): private CFLAGS += $(FF_UI_DEFINE)
$(FF_UI_CLIENTS) $(FF_UI_OBJ): compat/firefox/desktop.mk build/kwin-firefox-ui-mode
build/kwin-firefox-ui-mode: kwin-force
	@[ "$$(cat "$@" 2>/dev/null)" = "$(KWIN_FF_GUI):$(KWIN_FF_GDI)" ] || printf '%s\n' "$(KWIN_FF_GUI):$(KWIN_FF_GDI)" > "$@"
endif
endif

.PHONY: kwin-firefox-desktop-iso
kwin-firefox-desktop-iso:
	$(MAKE) KWIN_FIREFOX=1 KWIN_FF_LEAF=0 KWIN_FF_DUO=0 KWIN_FF_WORKER=0 KWIN_FF_CRT_WORKER=0 KWIN_FF_TRIO=1 KWIN_FF_MOZ=1 KWIN_FF_EXE=1 KWIN_FF_GUI=1 build/kamenos.elf build/rootfs.img
	sh compat/package-probe.sh build/kamenos-win64-desktop.iso compat/firefox/kwin-ff-exe.conf
