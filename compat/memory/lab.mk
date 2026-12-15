# Optional memory diagnostics; include after GUI and DLL make fragments.
KWIN_MEMORY ?= 0
ifeq ($(KWIN_MEMORY),1)
build/kwin_memory_lab.o: CFLAGS += -DKWIN_MEMORY_LAB_ENABLED
build/kwin_memory_lab.o: build/kwin-memory/fixture.h
build/kwin-memory/fixture.h: $(addprefix compat/memory/fixtures/,MemoryTest.exe memory.c SHA256SUMS embed.py)
	cd compat/memory/fixtures && sha256sum --check SHA256SUMS
	python3 -B compat/memory/fixtures/embed.py compat/memory/fixtures/MemoryTest.exe $@
ifeq ($(filter build/kwin_link.o,$(OBJ)),)
build/kwin_link.o: compat/dll/kwin_link.c $(wildcard compat/dll/*.h)
	$(CC) $(CFLAGS) -c $< -o $@
OBJ += build/kwin_link.o
build/kamenos.elf: build/kwin_link.o
endif
endif
build/kwin-memory-mode: kwin-force
	@[ "$$(cat "$@" 2>/dev/null)" = "$(KWIN_MEMORY)" ] || printf '%s\n' "$(KWIN_MEMORY)" > "$@"
build/kwin_memory_lab.o: build/kwin-memory-mode
.PHONY: kwin-memory-iso
kwin-memory-iso:
	$(MAKE) KWIN_MEMORY=1 KWIN_DLL=1 build/kamenos.elf build/rootfs.img
	sh compat/package-probe.sh build/kamenos-win64-memory.iso compat/memory/kwin-memory.conf
