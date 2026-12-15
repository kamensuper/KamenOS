CC ?= cc
MINGW_CC ?= x86_64-w64-mingw32-gcc
KERNEL := ../../kernel
OUT ?= ../../build/wintime
FLAGS := -std=gnu11 -Wall -Wextra -Werror -Wno-missing-field-initializers -I$(KERNEL)
SOURCES := check.c $(KERNEL)/kwin_time.c $(KERNEL)/kwin_vm.c
INPUTS := $(SOURCES) calendar.c calendar.h time_vm.c $(KERNEL)/kwin_time.h $(KERNEL)/kwin_vm.h $(KERNEL)/k.h
.PHONY: check sanitize fixture
check: $(OUT)/check
	$(OUT)/check
sanitize: $(OUT)/check-asan
	ASAN_OPTIONS=detect_leaks=0 UBSAN_OPTIONS=halt_on_error=1 $(OUT)/check-asan
$(OUT):
	mkdir -p $@
$(OUT)/check: $(INPUTS) | $(OUT)
	$(CC) $(FLAGS) -O2 -DKWIN_VM_HOST_TEST $(SOURCES) -o $@
$(OUT)/check-asan: $(INPUTS) | $(OUT)
	$(CC) $(FLAGS) -O1 -g -DKWIN_VM_HOST_TEST -fsanitize=address,undefined -no-pie $(SOURCES) -o $@
fixture: $(OUT)/clock.exe
	objdump -p $< > $(OUT)/clock-imports.txt
	sha256sum $<
$(OUT)/clock.exe: clock.c | $(OUT)
	$(MINGW_CC) -Os -std=c11 -Wall -Wextra -Werror -s -nostdlib -ffreestanding \
	    -fno-stack-protector -fno-asynchronous-unwind-tables -fno-unwind-tables \
	    -Wl,--image-base,0x400000,--entry,entry,--subsystem,console,--no-insert-timestamp \
	    -Wl,--disable-reloc-section -o $@ $< -lkernel32
