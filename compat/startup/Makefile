# The kernel adapter builds the same freestanding serializer tested here.
CC ?= cc
OUT ?= ../../build/kwin-startup
KERNEL = ../../kernel
WARN = -Wall -Wextra -Wpedantic -Werror -Wconversion -Wshadow
CFLAGS = -std=c11 -O2 $(WARN)
FREESTANDING = -ffreestanding -fno-stack-protector -fno-tree-loop-distribute-patterns \
               -m64 -mno-red-zone -mno-sse -mno-sse2 -mcmodel=kernel -fno-pic -fno-pie
SAN = -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all \
      -fno-omit-frame-pointer -fno-pie -no-pie
P_SRC = test_process.c $(KERNEL)/kwin_process.c $(KERNEL)/kwin_vm.c
P_DEPS = $(P_SRC) $(KERNEL)/kwin_process.h $(KERNEL)/kwin_process_ids.h \
         $(KERNEL)/kwin_vm.h $(KERNEL)/k.h kwin_startup.c kwin_startup.h
P_FLAGS = -I$(KERNEL) -DKWIN_VM_HOST_TEST

.PHONY: check sanitize
check: $(OUT)/test $(OUT)/test-process $(OUT)/kwin_startup.o $(OUT)/kwin_process.o
	$(OUT)/test
	$(OUT)/test-process
	test -z "$$(nm -u $(OUT)/kwin_startup.o)"
sanitize: $(OUT)/test-sanitize $(OUT)/test-process-sanitize
	ASAN_OPTIONS=detect_leaks=0 $(OUT)/test-sanitize
	ASAN_OPTIONS=detect_leaks=0 $(OUT)/test-process-sanitize
$(OUT):
	mkdir -p "$@"
$(OUT)/test: kwin_startup.c kwin_startup.h test_startup.c | $(OUT)
	$(CC) $(CFLAGS) kwin_startup.c test_startup.c -o "$@"
$(OUT)/kwin_startup.o: kwin_startup.c kwin_startup.h | $(OUT)
	$(CC) $(CFLAGS) $(FREESTANDING) -c kwin_startup.c -o "$@"
$(OUT)/kwin_process.o: $(P_DEPS) | $(OUT)
	$(CC) $(CFLAGS) $(FREESTANDING) -I$(KERNEL) -c $(KERNEL)/kwin_process.c -o "$@"
$(OUT)/test-sanitize: kwin_startup.c kwin_startup.h test_startup.c | $(OUT)
	$(CC) $(CFLAGS) $(SAN) kwin_startup.c test_startup.c -o "$@"
$(OUT)/test-process: $(P_DEPS) | $(OUT)
	$(CC) $(CFLAGS) $(P_FLAGS) $(P_SRC) -o "$@"
$(OUT)/test-process-sanitize: $(P_DEPS) | $(OUT)
	$(CC) $(CFLAGS) $(P_FLAGS) $(SAN) $(P_SRC) -o "$@"
