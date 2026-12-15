MINGW ?= x86_64-w64-mingw32-
OUT ?= ../../build/kwin-pipes
FLAGS := -Os -std=c11 -ffreestanding -fno-stack-protector -fno-builtin \
         -fno-strict-aliasing -fno-asynchronous-unwind-tables -fno-unwind-tables \
         -Wall -Wextra -Werror -nostdlib -Wl,--image-base,0x400000,--entry,entry,--subsystem,console \
         -Wl,--no-insert-timestamp,--nxcompat,--strip-all,--disable-reloc-section
.PHONY: all verify
all: $(OUT)/fixture.h
$(OUT)/fixture.h: ferry.c Ferry.exe SHA256SUMS embed.py Makefile
	python3 -B embed.py "$(OUT)"
verify: all
	mkdir -p "$(OUT)/rebuilt"
	$(MINGW)gcc $(FLAGS) ferry.c -o "$(OUT)/rebuilt/Ferry.exe" -lkernel32
	$(MINGW)objdump -p "$(OUT)/rebuilt/Ferry.exe" > "$(OUT)/imports.txt"
	cmp "Ferry.exe" "$(OUT)/rebuilt/Ferry.exe"
