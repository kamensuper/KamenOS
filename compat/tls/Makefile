CC ?= cc
K := ../../kernel
L := ../lifecycle
D := ../dll
FLAGS := -std=c11 -I. -I$(K) -Ibuild -Wall -Wextra -Wpedantic -Werror -fno-common
SAN := -O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined -no-pie
RUN_SAN := ASAN_OPTIONS=detect_leaks=0:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1
SRC := tests/test_callbacks.c kwin_tls_lifecycle.c $(L)/kwin_lifetime.c $(L)/kwin_life_vm.c \
       $(L)/kwin_life_entry.S $(D)/kwin_link.c $(D)/kwin_dll.c $(D)/kwin_dll_vm.c \
       $(K)/kwin_pe.c $(K)/kwin_process.c $(K)/kwin_static_tls.c $(K)/kwin_vm.c
HEADERS := $(wildcard *.h $(L)/*.h $(D)/*.h $(K)/*.h ../startup/*.h) ../startup/kwin_startup.c build/fixture.h
IMAGES := fixtures/store.dll fixtures/reject/store.dll fixtures/thread_store.exe
.PHONY: all check sanitize check-fixtures rebuild freestanding
all: check
build:
	mkdir -p $@
build/fixture.h: $(IMAGES) fixtures/SHA256SUMS fixtures/embed.py | build
	python3 -B fixtures/embed.py $@
build/test_callbacks: $(SRC) $(HEADERS) | build
	$(CC) $(FLAGS) -DKWIN_VM_HOST_TEST -O2 $(SRC) -o $@
build/test_san: $(SRC) $(HEADERS) | build
	$(CC) $(FLAGS) -DKWIN_VM_HOST_TEST $(SAN) $(SRC) -o $@
check-fixtures: $(IMAGES) fixtures/SHA256SUMS
	cd fixtures && sha256sum -c SHA256SUMS
check: check-fixtures build/test_callbacks freestanding
	build/test_callbacks
sanitize: check-fixtures build/test_san
	$(RUN_SAN) build/test_san
build/%.o: %.c $(HEADERS) | build
	$(CC) $(FLAGS) -O2 -ffreestanding -mno-red-zone -mno-sse -mno-sse2 -mcmodel=kernel -fno-pie -fno-stack-protector -c $< -o $@
freestanding: build/kwin_tls_lifecycle.o
rebuild: check-fixtures | build
	sh fixtures/build.sh ../build/rebuilt
	cd build/rebuilt && sha256sum -c ../../fixtures/SHA256SUMS
