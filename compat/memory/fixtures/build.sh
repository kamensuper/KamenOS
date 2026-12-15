#!/bin/sh
set -eu
cd "$(dirname "$0")"
out=$1
mkdir -p "$out"
x86_64-w64-mingw32-gcc -Os -std=c11 -ffreestanding -fno-stack-protector -fno-builtin \
  -fno-strict-aliasing -Wall -Wextra -Werror -mconsole -nostdlib \
  -Wl,--image-base,0x400000,--no-insert-timestamp,-e,mainCRTStartup \
  -Wl,--nxcompat,--dynamicbase,--strip-all memory.c -o "$out/MemoryTest.exe" -lkernel32
