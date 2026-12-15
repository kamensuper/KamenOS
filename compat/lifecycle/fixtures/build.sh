#!/bin/sh
set -eu
cd "$(dirname "$0")"
out=${1:-../build}
mkdir -p "$out/reject"
cc=${MINGW_CC:-x86_64-w64-mingw32-gcc}
cflags='-std=c11 -O2 -Wall -Wextra -Werror -fno-stack-protector -ffreestanding -fno-builtin -nostdlib -Wl,--no-insert-timestamp,--nxcompat,--dynamicbase -s'
"$cc" $cflags -shared -Wl,--image-base,0x180000000,--entry,DllMain,--out-implib,"$out/libbase.a" base.c base.def -lkernel32 -o "$out/base.dll"
for variant in normal reject; do
    dest="$out"; opts=
    if [ "$variant" = reject ]; then opts=-DREJECT_ATTACH; dest="$out/reject"; fi
    "$cc" $cflags $opts -shared -Wl,--image-base,0x183000000,--entry,DllMain,--out-implib,"$dest/libchain.a" chain.c chain.def "$out/libbase.a" -lkernel32 -o "$dest/chain.dll"
done
"$cc" $cflags --param=min-pagesize=0 -Wl,--image-base,0x400000,--entry,entry -mconsole client.c "$out/libchain.a" -lkernel32 -o "$out/life.exe"
