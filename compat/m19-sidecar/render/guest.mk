# Only in an isolated source/build tree. Uses the normal M18 Win64 GUI fixture
# loader, but the only PE embedded here is built from probe.c, not Signal.exe.
ifneq ($(KWIN_GUI),1)
$(error Use KWIN_GUI=1)
endif
ifneq (,$(filter 1,$(KWIN_FIREFOX) $(KWIN_READER) $(KWIN_VIEWER) $(KWIN_FINDER) $(KWIN_DLL) $(KWIN_LIFE)))
$(error Do not mix the raster probe with Firefox or another lab)
endif
M19_RENDER ?= before
ifneq ($(M19_RENDER),before)
ifneq ($(M19_RENDER),after)
$(error M19_RENDER must be before or after)
endif
endif
MINGW ?= x86_64-w64-mingw32-
RA := compat/m19-sidecar/render
RG := build/m19-render/guest-$(M19_RENDER)
RG_OBJ := $(filter-out build/kwin_gui_lab.o build/win_gdi.o,$(OBJ)) $(RG)/runner.o $(RG)/win_gdi.o
RG_HASH := c42214de58f790be65fdd26e3653caec30fd6d748a0858962c46901e59dcd441
$(RG)/RasterCaps.exe: $(RA)/probe.c $(RA)/guest.mk
	mkdir -p $(@D)
	$(MINGW)gcc -Os -std=c11 -ffreestanding -fno-stack-protector -fno-builtin \
	-fno-strict-aliasing -Wall -Wextra -Werror -mwindows -nostdlib \
	-Wl,--image-base,0x400000,--no-insert-timestamp,-e,WinMainCRTStartup,--nxcompat,--dynamicbase,--strip-all \
	$< -o $@ -lgdi32 -lkernel32
$(RG)/kwin-gui/fixture.h: $(RG)/RasterCaps.exe $(RA)/guest.py compat/gui-test/embed.py
	mkdir -p $(@D)
	python3 -B $(RA)/guest.py embed $< $@
$(RG)/runner.o: $(RA)/runner.c kernel/kwin_gui_lab.c kernel/*.h $(RG)/kwin-gui/fixture.h
	$(CC) -I$(RG) $(CFLAGS) -DKWIN_GUI_LAB_ENABLED -c $< -o $@
$(RG)/win_gdi.c: kernel/win_gdi.c $(RA)/rastercaps.diff $(RA)/guest.mk
	@echo "$(RG_HASH)  $<" | sha256sum -c -
	mkdir -p $(@D)
ifeq ($(M19_RENDER),before)
	cp $< $@
else
	patch --batch --fuzz=0 --output=$@ $< < $(RA)/rastercaps.diff
endif
$(RG)/win_gdi.o: $(RG)/win_gdi.c kernel/*.h
	$(CC) $(CFLAGS) -c $< -o $@
$(RG)/build/kamenos.elf: $(RG_OBJ) $(LIBOBJ) linker.ld
	mkdir -p $(@D)
	$(LD) $(LDFLAGS) $(RG_OBJ) $(LIBOBJ) -o $@
.PHONY: m19-render-iso
m19-render-iso: $(RG)/build/kamenos.elf build/rootfs.img
	$(MAKE) -s -C limine
	@echo "$(RG_HASH)  kernel/win_gdi.c" | sha256sum -c -
	ln -sfn ../../../limine $(RG)/limine
	ln -sfn ../../../rootfs.img $(RG)/build/rootfs.img
	cd $(RG) && sh ../../../compat/package-probe.sh raster.iso ../../../compat/kwin-gui.conf
