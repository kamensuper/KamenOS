# The ordinary lab build uses the reviewed PE below. "make verify"
# rebuilds from the original two KamenOS wallpapers and compares the bytes.
MINGW ?= x86_64-w64-mingw32-
CC ?= cc
OUT ?= ../../build/kwin-viewer
ART := ../../rootfs/usr/share/backgrounds
R := $(OUT)/rebuilt
CFLAGS_GUI := -Os -std=c11 -ffreestanding -fno-stack-protector -fno-builtin \
	-fno-strict-aliasing -Wall -Wextra -Werror -mwindows -nostdlib
LDFLAGS_GUI := -Wl,--image-base,0x400000,--no-insert-timestamp,-e,WinMainCRTStartup \
	-Wl,--nxcompat,--dynamicbase,--strip-all
.PHONY: all inspect verify rebuild
all: $(OUT)/fixture.h
$(OUT) $(R):
	mkdir -p "$@"
$(OUT)/fixture.h: viewer.c art.S pack.c Viewer.exe SHA256SUMS Makefile embed.py ../gui-test/embed.py | $(OUT)
	sha256sum --check SHA256SUMS
	python3 -B embed.py Viewer.exe "$@"
	cp Viewer.exe "$(OUT)/Viewer.exe"
$(R)/pack: pack.c | $(R)
	$(CC) -std=c11 -O2 -Wall -Wextra -Werror $< -o $@
$(R)/%.bgr: $(ART)/%.bmp $(R)/pack
	$(R)/pack "$<" "$@"
$(R)/Viewer.exe: viewer.c art.S Makefile $(R)/canyon.bgr $(R)/basalt.bgr
	$(MINGW)gcc $(CFLAGS_GUI) viewer.c art.S -Wa,-I$(R) $(LDFLAGS_GUI) -o "$@" -lgdi32 -luser32 -lkernel32
rebuild: $(R)/Viewer.exe
verify: all rebuild
	python3 -B embed.py "$(R)/Viewer.exe" "$(R)/fixture.h"
	cmp Viewer.exe "$(R)/Viewer.exe"
	cmp "$(OUT)/fixture.h" "$(R)/fixture.h"
inspect: all
	$(MINGW)objdump -p "$(OUT)/Viewer.exe"
