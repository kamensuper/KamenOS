MINGW ?= x86_64-w64-mingw32-
OUT ?= ../../build/kwin-threads
FLAGS := -Os -std=c11 -ffreestanding -fno-stack-protector -fno-builtin \
         -fno-strict-aliasing -fno-asynchronous-unwind-tables -fno-unwind-tables \
         -Wall -Wextra -Werror -nostdlib -Wl,--image-base,0x400000,--entry,entry,--subsystem,console \
         -Wl,--no-insert-timestamp,--nxcompat,--strip-all,--disable-reloc-section
.PHONY: all verify
all: $(OUT)/fixture.h
$(OUT)/fixture.h: relay.c Relay.exe SHA256SUMS embed.py Makefile
	python3 -B embed.py "$(OUT)"
verify: all
	mkdir -p "$(OUT)/rebuilt"
	$(MINGW)gcc $(FLAGS) relay.c -o "$(OUT)/rebuilt/Relay.exe" -lkernel32
	$(MINGW)objdump -p "$(OUT)/rebuilt/Relay.exe" > "$(OUT)/imports.txt"
	cmp "Relay.exe" "$(OUT)/rebuilt/Relay.exe"
