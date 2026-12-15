# Optional, independent diagnostic. Requires the DLL binder and memory adapter.
KWIN_APISET ?= 0
ifeq ($(KWIN_APISET),1)
ifneq ($(KWIN_DLL)$(KWIN_MEMORY),11)
$(error KWIN_APISET=1 also requires KWIN_DLL=1 and KWIN_MEMORY=1)
endif
build/main.o: CFLAGS += -DKWIN_APISET_LAB_ENABLED
KWIN_APISET_C := build/kwin_apiset.o build/kwin_apiset_lab.o
$(KWIN_APISET_C): build/%.o: compat/apiset/%.c $(wildcard compat/apiset/*.h compat/dll/*.h kernel/*.h) compat/apiset/contracts.inc
	$(CC) $(CFLAGS) -Werror -c $< -o $@
build/kwin_apiset_lab.o: build/kwin-apiset/fixture.h
build/kwin-apiset/fixture.h: $(addprefix compat/apiset/fixtures/,Contracts.exe wrong-version.exe wrong-symbol.exe data.dll SHA256SUMS embed.py)
	python3 -B compat/apiset/fixtures/embed.py $@
OBJ += $(KWIN_APISET_C)
build/kamenos.elf: $(KWIN_APISET_C)
endif
build/kwin-apiset-mode: kwin-force
	@[ "$$(cat "$@" 2>/dev/null)" = "$(KWIN_APISET)" ] || printf '%s\n' "$(KWIN_APISET)" > "$@"
build/main.o: build/kwin-apiset-mode
.PHONY: kwin-apiset-iso
kwin-apiset-iso:
	$(MAKE) KWIN_APISET=1 KWIN_THREADS=1 KWIN_TLS=1 KWIN_MEMORY=1 KWIN_LIFE=1 KWIN_DLL=1 KWIN_GUI=1 KWIN_VIEWER=1 build/kamenos.elf build/rootfs.img
	sh compat/package-probe.sh build/kamenos-win64-apiset.iso compat/apiset/kwin-apiset.conf
