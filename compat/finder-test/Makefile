# The ordinary lab build uses the reviewed PE below. "make verify"
# rebuilds from source and compares the bytes. No document is compiled in.
MINGW ?= x86_64-w64-mingw32-
OUT ?= ../../build/kwin-finder
R := $(OUT)/rebuilt
CFLAGS_GUI := -Os -std=c11 -ffreestanding -fno-stack-protector -fno-builtin \
	-fno-strict-aliasing -Wall -Wextra -Werror -mwindows -nostdlib
LDFLAGS_GUI := -Wl,--image-base,0x400000,--no-insert-timestamp,-e,WinMainCRTStartup \
	-Wl,--nxcompat,--dynamicbase,--strip-all
.PHONY: all inspect verify rebuild
all: $(OUT)/fixture.h
$(OUT) $(R):
	mkdir -p "$@"
$(OUT)/fixture.h: finder.c Finder.exe SHA256SUMS Makefile embed.py ../gui-test/embed.py | $(OUT)
	sha256sum --check SHA256SUMS
	python3 -B embed.py Finder.exe "$@"
	cp Finder.exe "$(OUT)/Finder.exe"
$(R)/Finder.exe: finder.c Makefile | $(R)
	$(MINGW)gcc $(CFLAGS_GUI) finder.c $(LDFLAGS_GUI) -o "$@" -lgdi32 -luser32 -lkernel32
rebuild: $(R)/Finder.exe
verify: all rebuild
	python3 -B embed.py "$(R)/Finder.exe" "$(R)/fixture.h"
	cmp Finder.exe "$(R)/Finder.exe"
	cmp "$(OUT)/fixture.h" "$(R)/fixture.h"
inspect: all
	$(MINGW)objdump -p "$(OUT)/Finder.exe"
