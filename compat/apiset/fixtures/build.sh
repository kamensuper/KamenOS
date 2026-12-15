#!/bin/sh
set -eu
cd "$(dirname "$0")"
out=${1:-../build}
mkdir -p "$out"
cc=${MINGW_CC:-x86_64-w64-mingw32-gcc}
cflags='-std=c11 -O2 -Wall -Wextra -Werror -fno-stack-protector -ffreestanding -fno-builtin -nostdlib -Wl,--no-insert-timestamp,--nxcompat,--dynamicbase -s'
python3 -B imports.py "$out"
"$cc" $cflags -Wl,--image-base,0x400000,--entry,entry -mconsole client.c "$out"/contract[0-8].a -lkernel32 -o "$out/Contracts.exe"
for mode in wrong-version wrong-symbol; do
    opts=
    if [ "$mode" = wrong-symbol ]; then opts=-DWRONG_CONTRACT; fi
    "$cc" $cflags $opts -Wl,--image-base,0x400000,--entry,entry -mconsole denied.c "$out/$mode.a" -lkernel32 -o "$out/$mode.exe"
done
"$cc" $cflags -shared -Wl,--image-base,0x180000000,--entry,0 data.c -o "$out/data.dll"
