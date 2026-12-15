CLANG ?= clang-19
MINGW ?= x86_64-w64-mingw32-
OUT ?= ../../build/kwin-native-tls
FLAGS := -Os -std=c11 -ffreestanding -fno-stack-protector -fno-builtin \
         -fno-strict-aliasing -fno-asynchronous-unwind-tables -fno-unwind-tables \
         -Wall -Wextra -Werror -nostdlib -Wl,--image-base,0x500000,--entry,entry,--subsystem,console \
         -Wl,--no-insert-timestamp,--nxcompat,--strip-all,--dynamicbase
.PHONY: all verify rebuild
CLANGFLAGS = -target x86_64-pc-windows-msvc -Os -ffreestanding -fno-stack-protector \
             -fno-asynchronous-unwind-tables -Wall -Wextra -Werror
all: $(OUT)/fixture.h
$(OUT)/fixture.h: native_relay.c native_tls.c native_tls.h NativeRelay.exe SHA256SUMS embed.py Makefile
	python3 -B embed.py "$(OUT)"
rebuild:
	mkdir -p "$(OUT)/rebuilt"
	$(CLANG) $(CLANGFLAGS) -c native_tls.c -o "$(OUT)/rebuilt/native_tls.o"
	$(MINGW)gcc $(FLAGS) native_relay.c "$(OUT)/rebuilt/native_tls.o" -o "$(OUT)/rebuilt/NativeRelay.exe" -lkernel32
	$(MINGW)objdump -p "$(OUT)/rebuilt/NativeRelay.exe" > "$(OUT)/imports.txt"
	$(MINGW)objdump -dr "$(OUT)/rebuilt/native_tls.o" > "$(OUT)/native_tls.txt"
	grep -q 'gs:0x58' "$(OUT)/native_tls.txt"
	grep -q 'IMAGE_REL_AMD64_SECREL' "$(OUT)/native_tls.txt"
verify: all rebuild
	cmp "NativeRelay.exe" "$(OUT)/rebuilt/NativeRelay.exe"
