# Optional static TLS callbacks, included after compat/lifecycle/lab.mk.
KWIN_TLS ?= 0
ifeq ($(KWIN_TLS),1)
ifneq ($(KWIN_LIFE),1)
$(error KWIN_TLS=1 also requires KWIN_LIFE=1)
endif
build/main.o: CFLAGS += -DKWIN_TLS_LAB_ENABLED
KWIN_TLS_C := build/kwin_tls_lifecycle.o build/kwin_tls_lab.o
$(KWIN_TLS_C): build/%.o: compat/tls/%.c $(wildcard compat/tls/*.h compat/lifecycle/*.h compat/dll/*.h kernel/*.h)
	$(CC) $(CFLAGS) -c $< -o $@
build/kwin_tls_lab.o: build/kwin-tls/fixture.h
build/kwin-tls/fixture.h: $(addprefix compat/tls/fixtures/,store.dll reject/store.dll thread_store.exe SHA256SUMS embed.py)
	python3 -B compat/tls/fixtures/embed.py $@
OBJ += $(KWIN_TLS_C)
build/kamenos.elf: $(KWIN_TLS_C)
endif
build/kwin-tls-mode: kwin-force
	@[ "$$(cat "$@" 2>/dev/null)" = "$(KWIN_TLS)" ] || printf '%s\n' "$(KWIN_TLS)" > "$@"
build/main.o: build/kwin-tls-mode
.PHONY: kwin-tls-iso
kwin-tls-iso:
	$(MAKE) KWIN_TLS=1 KWIN_LIFE=1 KWIN_DLL=1 KWIN_GUI=1 build/kamenos.elf build/rootfs.img
	sh compat/package-probe.sh build/kamenos-win64-tls.iso compat/tls/kwin-tls.conf
