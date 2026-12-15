# The ordinary lab build uses the reviewed PE below. "make verify"
# rebuilds from source and compares the bytes. No document is compiled in.
MINGW ?= x86_64-w64-mingw32-
OUT ?= ../../build/kwin-reader
R := $(OUT)/rebuilt
CFLAGS_GUI := -Os -std=c11 -ffreestanding -fno-stack-protector -fno-builtin \
	-fno-strict-aliasing -Wall -Wextra -Werror -mwindows -nostdlib
LDFLAGS_GUI := -Wl,--image-base,0x400000,--no-insert-timestamp,-e,WinMainCRTStartup \
	-Wl,--nxcompat,--dynamicbase,--strip-all
.PHONY: all inspect verify rebuild
all: $(OUT)/fixture.h
$(OUT) $(R):
	mkdir -p "$@"
$(OUT)/fixture.h: reader.c Reader.exe SHA256SUMS Makefile embed.py ../gui-test/embed.py | $(OUT)
	sha256sum --check SHA256SUMS
	python3 -B embed.py Reader.exe "$@"
	cp Reader.exe "$(OUT)/Reader.exe"
$(R)/Reader.exe: reader.c Makefile | $(R)
	$(MINGW)gcc $(CFLAGS_GUI) reader.c $(LDFLAGS_GUI) -o "$@" -lgdi32 -luser32 -lkernel32
rebuild: $(R)/Reader.exe
verify: all rebuild
	python3 -B embed.py "$(R)/Reader.exe" "$(R)/fixture.h"
	cmp Reader.exe "$(R)/Reader.exe"
	cmp "$(OUT)/fixture.h" "$(R)/fixture.h"
inspect: all
	$(MINGW)objdump -p "$(OUT)/Reader.exe"
