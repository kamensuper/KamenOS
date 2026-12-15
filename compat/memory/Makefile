CC ?= cc
OUT ?= ../../build/kwin-memory
KERNEL = ../../kernel
CFLAGS = -std=c11 -O2 -Wall -Wextra -Wpedantic -Werror -Wconversion -Wshadow
SAN = -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all \
      -fno-omit-frame-pointer -fno-pie -no-pie
SRC = test_memory.c $(KERNEL)/kwin_process.c $(KERNEL)/kwin_vm.c $(KERNEL)/kwin_memory.c
DEPS = $(SRC) $(KERNEL)/kwin_process.h $(KERNEL)/kwin_process_ids.h \
       $(KERNEL)/kwin_memory.h $(KERNEL)/kwin_vm.h $(KERNEL)/k.h \
       ../startup/kwin_startup.c ../startup/kwin_startup.h
HOST = -I$(KERNEL) -DKWIN_VM_HOST_TEST
.PHONY: check sanitize
check: $(OUT)/test-memory
	$(OUT)/test-memory
sanitize: $(OUT)/test-memory-sanitize
	ASAN_OPTIONS=detect_leaks=0 $(OUT)/test-memory-sanitize
$(OUT):
	mkdir -p "$@"
$(OUT)/test-memory: $(DEPS) | $(OUT)
	$(CC) $(CFLAGS) $(HOST) $(SRC) -o "$@"
$(OUT)/test-memory-sanitize: $(DEPS) | $(OUT)
	$(CC) $(CFLAGS) $(HOST) $(SAN) $(SRC) -o "$@"
