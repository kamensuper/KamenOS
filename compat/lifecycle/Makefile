CC ?= cc
K := ../../kernel
FLAGS := -std=c11 -I. -I$(K) -Wall -Wextra -Wpedantic -Werror -fno-common
SAN := -O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined -no-pie
RUN_SAN := ASAN_OPTIONS=detect_leaks=0:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1
SRC := tests/test_lifetime.c kwin_lifetime.c ../dll/kwin_link.c ../dll/kwin_dll.c $(K)/kwin_pe.c
HEADERS := $(wildcard *.h ../dll/*.h) $(K)/kwin_pe.h $(K)/k.h
.PHONY: all check sanitize check-fixtures rebuild freestanding
all: check
build:
	mkdir -p $@
build/test_lifetime: $(SRC) $(HEADERS) | build
	$(CC) $(FLAGS) -O2 $(SRC) -o $@
build/test_san: $(SRC) $(HEADERS) | build
	$(CC) $(FLAGS) $(SAN) $(SRC) -o $@
check-fixtures:
	cd fixtures && sha256sum -c SHA256SUMS
check: check-fixtures build/test_lifetime freestanding
	build/test_lifetime
sanitize: check-fixtures build/test_san
	$(RUN_SAN) build/test_san
build/%.o: %.c $(HEADERS) | build
	$(CC) $(FLAGS) -O2 -ffreestanding -mno-red-zone -mno-sse -mno-sse2 -mcmodel=kernel -fno-pie -fno-stack-protector -c $< -o $@
build/kwin_life_entry.o: kwin_life_entry.S | build
	$(CC) -c $< -o $@
freestanding: build/kwin_lifetime.o build/kwin_life_vm.o build/kwin_life_entry.o
	@readelf -r build/kwin_life_entry.o | grep -q 'There are no relocations'
rebuild: check-fixtures | build
	sh fixtures/build.sh ../build/rebuilt
	cd build/rebuilt && sha256sum -c ../../fixtures/SHA256SUMS
