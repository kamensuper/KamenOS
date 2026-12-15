# Optional additional Makefile fragment, included AFTER compat/dll/lab.mk.
KWIN_LIFE ?= 0
ifeq ($(KWIN_LIFE),1)
ifneq ($(KWIN_DLL),1)
$(error KWIN_LIFE=1 also requires KWIN_DLL=1)
endif
build/main.o: CFLAGS += -DKWIN_LIFE_LAB_ENABLED
KWIN_LIFE_C := build/kwin_lifetime.o build/kwin_life_vm.o build/kwin_life_lab.o
$(KWIN_LIFE_C): build/%.o: compat/lifecycle/%.c $(wildcard compat/lifecycle/*.h compat/dll/*.h kernel/*.h)
	$(CC) $(CFLAGS) -c $< -o $@
build/kwin_life_entry.o: compat/lifecycle/kwin_life_entry.S
	$(CC) $(CFLAGS) -c $< -o $@
build/kwin_life_lab.o: build/kwin-life/fixture.h
build/kwin-life/fixture.h: $(addprefix compat/lifecycle/fixtures/,base.dll chain.dll reject/chain.dll life.exe SHA256SUMS embed.py)
	python3 -B compat/lifecycle/fixtures/embed.py $@
OBJ += $(KWIN_LIFE_C) build/kwin_life_entry.o
build/kamenos.elf: $(KWIN_LIFE_C) build/kwin_life_entry.o
endif
build/kwin-life-mode: kwin-force
	@[ "$$(cat "$@" 2>/dev/null)" = "$(KWIN_LIFE)" ] || printf '%s\n' "$(KWIN_LIFE)" > "$@"
build/main.o: build/kwin-life-mode
.PHONY: kwin-life-iso
kwin-life-iso:
	$(MAKE) KWIN_LIFE=1 KWIN_DLL=1 KWIN_GUI=1 build/kamenos.elf build/rootfs.img
	sh compat/package-probe.sh build/kamenos-win64-life.iso compat/lifecycle/kwin-life.conf
