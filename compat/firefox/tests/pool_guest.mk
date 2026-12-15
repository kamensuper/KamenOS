# Test-only replacement for the thread lab entry point. Never part of an
# ordinary kernel, Firefox launcher or the existing Relay.exe regression.
ifneq ($(KWIN_GUI),1)
$(error The private pool fixture requires the normal Win64 PE linker)
endif
ifneq ($(KWIN_THREADS),0)
$(error Cannot combine two thread labs)
endif
build/main.o build/kwin_enter.o: CFLAGS += -DKWIN_THREAD_LAB_ENABLED
POOL_OBJ := $(addprefix build/kwin-pool/,firefox/tests/pool_driver.o \
  firefox/kwin_ff_thread.o firefox/kwin_ff_pool.o firefox/kwin_ff_handles.o \
  firefox/kwin_ff_local.o firefox/kwin_ff_wait.o firefox/kwin_crtstrings.o \
  firefox/kwin_crtlocale.o dll/kwin_dll.o dll/kwin_dll_vm.o threads/kwin_threads.o)
$(POOL_OBJ): build/kwin-pool/%.o: compat/%.c $(wildcard compat/firefox/*.h compat/dll/*.h compat/threads/*.h kernel/*.h)
	@mkdir -p $(@D)
	$(CC) $(CFLAGS) -Werror -DKWIN_FF_WAIT_SCHEDULER -DKWIN_FF_POOL_ENABLED -c $< -o $@
build/kwin-pool/firefox/tests/pool_driver.o: build/kwin-pool/fixture.h
OBJ += $(POOL_OBJ)
build/kamenos.elf: $(POOL_OBJ)
