CC ?= cc
OUT ?= ../../build/kwin-static-tls
KERNEL = ../../kernel
FIXTURES ?= ../tls/fixtures
CFLAGS = -std=c11 -O2 -Wall -Wextra -Wpedantic -Werror -Wconversion -Wshadow -I$(KERNEL)
FREESTANDING = -ffreestanding -fno-stack-protector -fno-tree-loop-distribute-patterns \
               -m64 -mno-red-zone -mno-sse -mno-sse2 -mcmodel=kernel -fno-pic -fno-pie
SAN = -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all \
      -fno-omit-frame-pointer -fno-pie -no-pie
SOURCES = test_static_tls.c $(KERNEL)/kwin_static_tls.c $(KERNEL)/kwin_pe.c \
          $(KERNEL)/kwin_process.c $(KERNEL)/kwin_vm.c
DEPS = $(SOURCES) $(KERNEL)/kwin_tls_seed.h $(KERNEL)/kwin_static_tls.h $(KERNEL)/kwin_process.h \
       $(KERNEL)/kwin_vm.h $(KERNEL)/kwin_pe.h $(KERNEL)/k.h \
       ../startup/kwin_startup.c ../startup/kwin_startup.h
.PHONY: check sanitize fixtures
fixtures:
	cd "$(FIXTURES)" && sha256sum --check SHA256SUMS
check: fixtures $(OUT)/test $(OUT)/kwin_static_tls.o
	$(OUT)/test "$(FIXTURES)"
sanitize: fixtures $(OUT)/test-sanitize
	ASAN_OPTIONS=detect_leaks=0 $(OUT)/test-sanitize "$(FIXTURES)"
$(OUT):
	mkdir -p "$@"
$(OUT)/test: $(DEPS) | $(OUT)
	$(CC) $(CFLAGS) -DKWIN_VM_HOST_TEST $(SOURCES) -o "$@"
$(OUT)/test-sanitize: $(DEPS) | $(OUT)
	$(CC) $(CFLAGS) -DKWIN_VM_HOST_TEST $(SAN) $(SOURCES) -o "$@"
$(OUT)/kwin_static_tls.o: $(DEPS) | $(OUT)
	$(CC) $(CFLAGS) $(FREESTANDING) -c $(KERNEL)/kwin_static_tls.c -o "$@"
