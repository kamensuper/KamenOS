#!/bin/sh
set -eu
cd "$(dirname "$0")"
out=${1:-../build}
mkdir -p "$out"
cc=${MINGW_CC:-x86_64-w64-mingw32-gcc}
cflags='-std=c11 -O2 -Wall -Wextra -Werror -fno-stack-protector -ffreestanding -fno-builtin -nostdlib -Wl,--no-insert-timestamp,--nxcompat,--dynamicbase -s'
"$cc" $cflags -shared -Wl,--image-base,0x180000000,--entry,0,--out-implib,"$out/libarith.a" arith.c arith.def -o "$out/arith.dll"
for variant in static dynamic; do
    opts=
    if [ "$variant" = dynamic ]; then opts=-DDYNAMIC_TEST; fi
    "$cc" $cflags $opts -Wl,--image-base,0x400000,--entry,entry -mconsole client.c "$out/libarith.a" -lkernel32 -o "$out/client-$variant.exe"
done
