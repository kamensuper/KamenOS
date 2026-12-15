# Opt-in PE32+ test. Does not replace the ordinary GUI or Firefox fixtures.
# make -f Makefile -f compat/gdi/surface.mk KWIN_GUI=1 kwin-surface-iso
ifneq ($(KWIN_GUI),1)
$(error The surface test requires KWIN_GUI=1)
endif
ifneq ($(filter 1,$(KWIN_FIREFOX) $(KWIN_VIEWER) $(KWIN_DLL) $(KWIN_READER)),)
$(error The surface test needs an isolated KWIN_GUI build)
endif
S_DIR := build/kwin-surface
S_OBJS := $(filter-out build/kwin_gui_lab.o,$(OBJ)) $(S_DIR)/runner.o
MINGW ?= x86_64-w64-mingw32-
$(S_DIR):
	mkdir -p $@
$(S_DIR)/Surface.exe: compat/gdi/surface.c compat/gdi/surface.mk | $(S_DIR)
	$(MINGW)gcc -Os -std=c11 -ffreestanding -fno-stack-protector -fno-builtin \
	-fno-strict-aliasing -Wall -Wextra -Werror -mwindows -nostdlib \
	-Wl,--image-base,0x400000,--no-insert-timestamp,-e,WinMainCRTStartup,--nxcompat,--dynamicbase,--strip-all \
	$< -o $@ -lgdi32 -luser32 -lkernel32
$(S_DIR)/surface.h: $(S_DIR)/Surface.exe compat/gdi/surface_embed.py compat/gui-test/embed.py
	python3 -B compat/gdi/surface_embed.py $< $@
$(S_DIR)/runner.o: compat/gdi/surface_runner.c kernel/kwin_gui_lab.c kernel/*.h $(S_DIR)/surface.h build/kwin-gui/fixture.h
	$(CC) $(CFLAGS) -DKWIN_GUI_LAB_ENABLED -c $< -o $@
$(S_DIR)/build/kamenos.elf: $(S_OBJS) $(LIBOBJ) linker.ld
	mkdir -p $(@D)
	$(LD) $(LDFLAGS) $(S_OBJS) $(LIBOBJ) -o $@
.PHONY: kwin-surface-iso
kwin-surface-iso: $(S_DIR)/build/kamenos.elf build/rootfs.img
	ln -sfn ../../limine $(S_DIR)/limine
	ln -sfn ../../rootfs.img $(S_DIR)/build/rootfs.img
	cd $(S_DIR) && sh ../../compat/package-probe.sh ../kamenos-win64-surface.iso ../../compat/kwin-gui.conf
