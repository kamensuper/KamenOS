# Optional additional Makefile fragment, included AFTER KWIN_GUI rules.
# KWIN_DLL=1 links the trusted, opt-in DLL diagnostic (not a disk launcher).
KWIN_DLL ?= 0
ifeq ($(KWIN_DLL),1)
build/main.o: CFLAGS += -DKWIN_DLL_LAB_ENABLED
KWIN_DLL_OBJ := build/kwin_dll.o build/kwin_dll_vm.o build/kwin_dll_lab.o
ifneq ($(KWIN_GUI),1)
KWIN_DLL_OBJ += build/kwin_link.o
endif
$(KWIN_DLL_OBJ): build/%.o: compat/dll/%.c $(wildcard compat/dll/*.h kernel/*.h)
	$(CC) $(CFLAGS) -c $< -o $@
build/kwin_dll_lab.o: build/kwin-dll/fixture.h
build/kwin-dll/fixture.h: $(addprefix compat/dll/fixtures/,arith.dll client-static.exe client-dynamic.exe SHA256SUMS embed.py)
	python3 -B compat/dll/fixtures/embed.py $@
OBJ += $(KWIN_DLL_OBJ)
build/kamenos.elf: $(KWIN_DLL_OBJ)
endif
build/kwin-dll-mode: kwin-force
	@[ "$$(cat "$@" 2>/dev/null)" = "$(KWIN_DLL)" ] || printf '%s\n' "$(KWIN_DLL)" > "$@"
build/main.o: build/kwin-dll-mode
.PHONY: kwin-dll-iso
kwin-dll-iso:
	$(MAKE) KWIN_DLL=1 KWIN_GUI=1 build/kamenos.elf build/rootfs.img
	sh compat/package-probe.sh build/kamenos-win64-dll.iso compat/dll/kwin-dll.conf
