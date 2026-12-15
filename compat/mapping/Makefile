# Link the production KamenOS VFS, FalsFS, Win64 file service, and page
# walker. The only substitutes are a private RAM block device, MMU and heap.
CC ?= cc
K := ../../kernel
B := ../../build/kwin-mapping
CFLAGS := -std=gnu11 -O2 -g -fno-pie -ffunction-sections -fdata-sections \
  -I$(K) -I../../limine -DLIMINE_API_REVISION=2 -DKWIN_VM_HOST_TEST \
  -Wall -Wextra -Werror -Wno-unused-parameter -Wno-sign-compare -Wno-missing-field-initializers
LD := -no-pie -Wl,--gc-sections
SAN := -O1 -fno-omit-frame-pointer -fsanitize=address,undefined -fno-sanitize-recover=all
SRC := test.c $(K)/kwin_mapping.c $(K)/kwin_files.c $(K)/vfs.c $(K)/falsfs.c $(K)/kwin_vm.c
HDR := ../files/test.c $(K)/kwin_mapping.h $(K)/kwin_memory.h $(K)/kwin_files.h $(K)/kwin_vm.h $(K)/desk.h $(K)/falsfs.h $(K)/k.h
REN := $(foreach sym,memcpy memmove memset memcmp strlen strcmp strncmp strcasecmp strcpy strchr strrchr strstr atol klog panic,-D$(sym)=test_lib_$(sym))
LEAKS ?= 0
.PHONY: check sanitize
check: $(B)/test
	$(B)/test
sanitize: $(B)/test-san
	ASAN_OPTIONS=detect_leaks=$(LEAKS) $(B)/test-san
$(B):
	mkdir -p $@
$(B)/lib.o: $(K)/lib.c $(K)/k.h | $(B)
	$(CC) $(CFLAGS) $(REN) -ffreestanding -c $< -o $@
$(B)/lib-san.o: $(K)/lib.c $(K)/k.h | $(B)
	$(CC) $(CFLAGS) $(SAN) $(REN) -ffreestanding -c $< -o $@
$(B)/test: $(SRC) $(HDR) $(B)/lib.o
	$(CC) $(CFLAGS) $(SRC) $(B)/lib.o $(LD) -o $@
$(B)/test-san: $(SRC) $(HDR) $(B)/lib-san.o
	$(CC) $(CFLAGS) $(SAN) $(SRC) $(B)/lib-san.o $(LD) -o $@
