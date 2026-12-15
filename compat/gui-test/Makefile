# Ordinary lab builds take the exact reviewed PE, no SDK required.
# 'make verify' recompiles from source and compares the bytes.
MINGW ?= x86_64-w64-mingw32-
OUT ?= ../../build/kwin-gui
APP := $(OUT)/Signal.exe
CFLAGS_GUI := -Os -std=c11 -ffreestanding -fno-stack-protector -fno-builtin \
	-fno-strict-aliasing -Wall -Wextra -Werror -mwindows -nostdlib
LDFLAGS_GUI := -Wl,--image-base,0x400000,--no-insert-timestamp,-e,WinMainCRTStartup \
	-Wl,--nxcompat,--dynamicbase,--strip-all
.PHONY: all inspect verify check
all: $(OUT)/fixture.h
$(OUT):
	mkdir -p "$@"
$(OUT)/fixture.h: fixture.c Signal.exe SHA256SUMS Makefile embed.py | $(OUT)
	sha256sum --check SHA256SUMS
	python3 -B embed.py Signal.exe "$@"
	cp Signal.exe "$(APP)"
verify: all
	mkdir -p "$(OUT)/rebuilt"
	$(MINGW)gcc $(CFLAGS_GUI) fixture.c $(LDFLAGS_GUI) -o "$(OUT)/rebuilt/Signal.exe" -lgdi32 -luser32 -lkernel32
	python3 -B embed.py "$(OUT)/rebuilt/Signal.exe" "$(OUT)/rebuilt/fixture.h"
	cmp Signal.exe "$(OUT)/rebuilt/Signal.exe"
	cmp "$(OUT)/fixture.h" "$(OUT)/rebuilt/fixture.h"
inspect: all
	$(MINGW)objdump -p "$(APP)"
check: all
	python3 -B test_gui.py
