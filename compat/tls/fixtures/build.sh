#!/bin/sh
set -eu
cd "$(dirname "$0")"
out=${1:-../build}
mkdir -p "$out/reject"
cc=${MINGW_CC:-x86_64-w64-mingw32-gcc}
cflags='-std=c11 -O2 -Wall -Wextra -Werror -fno-stack-protector -ffreestanding -fno-builtin --param=min-pagesize=0 -nostdlib -Wl,--no-insert-timestamp,--nxcompat,--dynamicbase -s'
for variant in normal reject; do
    dest="$out"; opts=
    if [ "$variant" = reject ]; then opts=-DREJECT_ATTACH; dest="$out/reject"; fi
    "$cc" $cflags $opts -shared -Wl,--image-base,0x180000000,--entry,DllMain,--out-implib,"$dest/libstore.a" store.c store.def -lkernel32 -o "$dest/store.dll"
done
"$cc" $cflags -Wl,--image-base,0x400000,--entry,entry -mconsole client.c "$out/libstore.a" -lkernel32 -o "$out/thread_store.exe"
