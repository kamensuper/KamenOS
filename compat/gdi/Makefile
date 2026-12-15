# Link the real compositor, immediate-mode UI, renderer and checked guest
# memory walker. Simulate hardware, the panel and kernel allocator only.
CC ?= cc
# LeakSanitizer cannot attach inside some build sandboxes. Kamen heap
# counts are also checked in-process across teardown; opt in with LEAKS=1.
LEAKS ?= 0
K := ../../kernel
B := ../../build/kwin-gdi
CFLAGS := -std=gnu11 -O2 -g -fno-pie -ffunction-sections -fdata-sections \
  -I$(K) -I../../limine -DLIMINE_API_REVISION=2 -DKWIN_VM_HOST_TEST \
  -Wall -Wextra -Werror -Wno-unused-parameter -Wno-sign-compare -Wno-missing-field-initializers
LD := -no-pie -Wl,--gc-sections
SAN := -O1 -fno-omit-frame-pointer -fsanitize=address,undefined -fno-sanitize-recover=all
SRC := test.c $(K)/win_gui.c $(K)/win_gdi.c $(K)/win_bitmap.c $(K)/gfx.c $(K)/wm.c $(K)/ui.c $(K)/kwin_vm.c
HDR := $(K)/win_gui.h $(K)/win_gdi.h $(K)/win_gdi_private.h $(K)/win_bitmap.h $(K)/win_user32.h $(K)/kwin_vm.h $(K)/desk.h $(K)/gfx.h $(K)/k.h
REN := $(foreach sym,memcpy memmove memset memcmp strlen strcmp strncmp strcasecmp strcpy strchr strrchr strstr atol klog panic,-D$(sym)=test_lib_$(sym))
.PHONY: check sanitize
check: $(B)/test
	$(B)/test
sanitize: $(B)/test-san
	ASAN_OPTIONS=detect_leaks=$(LEAKS) $(B)/test-san
$(B):
	mkdir -p $@
../../build/fonts.bin:
	$(MAKE) -C ../.. build/fonts.bin
../../build/icons.bin:
	$(MAKE) -C ../.. build/icons.bin
$(B)/assets.o: assets.S ../../build/fonts.bin ../../build/icons.bin | $(B)
	$(CC) -c $< -o $@
$(B)/lib.o: $(K)/lib.c $(K)/k.h | $(B)
	$(CC) $(CFLAGS) $(REN) -ffreestanding -c $< -o $@
$(B)/lib-san.o: $(K)/lib.c $(K)/k.h | $(B)
	$(CC) $(CFLAGS) $(SAN) $(REN) -ffreestanding -c $< -o $@
$(B)/test: $(SRC) $(HDR) $(B)/assets.o $(B)/lib.o
	$(CC) $(CFLAGS) $(SRC) $(B)/assets.o $(B)/lib.o $(LD) -o $@
$(B)/test-san: $(SRC) $(HDR) $(B)/assets.o $(B)/lib-san.o
	$(CC) $(CFLAGS) $(SAN) $(SRC) $(B)/assets.o $(B)/lib-san.o $(LD) -o $@
