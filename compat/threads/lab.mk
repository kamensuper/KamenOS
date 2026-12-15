# Optional isolated Relay diagnostic. Uses the same checked PE binder as the GUI.
KWIN_THREADS ?= 0
ifeq ($(KWIN_THREADS),1)
build/main.o build/kwin_enter.o: CFLAGS += -DKWIN_THREAD_LAB_ENABLED
KWIN_THR_OBJ := build/kwin_thread_lab.o build/kwin_threads.o
$(KWIN_THR_OBJ): build/%.o: compat/threads/%.c $(wildcard compat/threads/*.h kernel/*.h)
	$(CC) $(CFLAGS) -Werror -c $< -o $@
build/kwin_thread_lab.o: build/kwin-threads/fixture.h
build/kwin-threads/fixture.h: $(addprefix compat/threads/,relay.c Makefile Relay.exe SHA256SUMS embed.py)
	$(MAKE) -s -C compat/threads
OBJ += $(KWIN_THR_OBJ)
build/kamenos.elf: $(KWIN_THR_OBJ)
endif
build/kwin-threads-mode: kwin-force
	@[ "$$(cat "$@" 2>/dev/null)" = "$(KWIN_THREADS)" ] || printf '%s\n' "$(KWIN_THREADS)" > "$@"
build/main.o build/kwin_enter.o: build/kwin-threads-mode
.PHONY: kwin-thread-iso
kwin-thread-iso:
	$(MAKE) KWIN_THREADS=1 KWIN_GUI=1 build/kamenos.elf build/rootfs.img
	sh compat/package-probe.sh build/kamenos-win64-thread.iso compat/threads/kwin-threads.conf
