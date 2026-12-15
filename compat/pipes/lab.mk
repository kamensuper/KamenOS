# The pipe pair shares the optional context-switch boundary with Relay.
KWIN_PIPES ?= 0
ifeq ($(KWIN_PIPES),1)
ifneq ($(KWIN_THREADS),1)
$(error KWIN_PIPES needs KWIN_THREADS=1)
endif
build/main.o build/kwin_enter.o: CFLAGS += -DKWIN_PIPE_LAB_ENABLED
KWIN_PIPES_OBJ := build/kwin_pipe_lab.o build/kwin_pipes.o
$(KWIN_PIPES_OBJ): build/%.o: compat/pipes/%.c $(wildcard compat/pipes/*.h kernel/*.h)
	$(CC) $(CFLAGS) -Werror -c $< -o $@
build/kwin_pipe_lab.o: build/kwin-pipes/fixture.h
build/kwin-pipes/fixture.h: $(addprefix compat/pipes/,ferry.c Makefile Ferry.exe SHA256SUMS embed.py)
	$(MAKE) -s -C compat/pipes
OBJ += $(KWIN_PIPES_OBJ)
build/kamenos.elf: $(KWIN_PIPES_OBJ)
endif
build/kwin-pipes-mode: kwin-force
	@[ "$$(cat "$@" 2>/dev/null)" = "$(KWIN_PIPES)" ] || printf '%s\n' "$(KWIN_PIPES)" > "$@"
build/main.o build/kwin_enter.o: build/kwin-pipes-mode
.PHONY: kwin-pipe-iso
kwin-pipe-iso:
	$(MAKE) KWIN_THREADS=1 KWIN_PIPES=1 KWIN_GUI=1 build/kamenos.elf build/rootfs.img
	sh compat/package-probe.sh build/kamenos-win64-pipe.iso compat/pipes/kwin-pipes.conf
