# Optional compiler-generated native static TLS test. Does not replace Relay.
KWIN_NATIVE_TLS ?= 0
ifeq ($(KWIN_NATIVE_TLS),1)
ifneq ($(KWIN_THREADS),1)
$(error KWIN_NATIVE_TLS=1 requires KWIN_THREADS=1)
endif
build/main.o: CFLAGS += -DKWIN_NATIVE_TLS_LAB_ENABLED
build/kwin_native_tls_lab.o: compat/native-tls/kwin_native_tls_lab.c $(wildcard compat/threads/*.h kernel/*.h) build/kwin-native-tls/fixture.h
	$(CC) $(CFLAGS) -Werror -c $< -o $@
build/kwin-native-tls/fixture.h: $(addprefix compat/native-tls/,native_relay.c native_tls.c native_tls.h Makefile NativeRelay.exe SHA256SUMS embed.py)
	$(MAKE) -s -C compat/native-tls
OBJ += build/kwin_native_tls_lab.o
build/kamenos.elf: build/kwin_native_tls_lab.o
endif
build/kwin-native-tls-mode: kwin-force
	@[ "$$(cat "$@" 2>/dev/null)" = "$(KWIN_NATIVE_TLS)" ] || printf '%s\n' "$(KWIN_NATIVE_TLS)" > "$@"
build/main.o: build/kwin-native-tls-mode
.PHONY: kwin-native-tls-iso
kwin-native-tls-iso:
	$(MAKE) KWIN_NATIVE_TLS=1 KWIN_THREADS=1 KWIN_TLS=1 KWIN_MEMORY=1 KWIN_LIFE=1 KWIN_DLL=1 KWIN_GUI=1 KWIN_VIEWER=1 KWIN_READER=1 build/kamenos.elf build/rootfs.img
	sh compat/package-probe.sh build/kamenos-win64-native-tls.iso compat/native-tls/kwin-native-tls.conf
