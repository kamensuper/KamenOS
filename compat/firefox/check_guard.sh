#!/bin/sh
# Usage: sh compat/firefox/check_guard.sh path/to/verified/core [OS-root] [out]
# No download, no executable loading from the supplied directory.
set -eu
core=$1
os=.
out=build/kwin-guard
if [ "$#" -gt 1 ]; then os=$2; fi
if [ "$#" -gt 2 ]; then out=$3; fi
src=$(dirname "$0")
cc=cc
mkdir -p "$out"
(
  cd "$core"
  sha256sum --strict -c - <<'HASHES'
6a6175344a8cb4215d3c5202f718531adc0c13828e36f47a13a934cee61c0c7b  firefox.exe
b70e0997bd8e7ea3e5caf90c84e33c07272e1ee11dba21ab16b596111019b2c4  mozglue.dll
HASHES
)
ssl=$os/vendor/bearssl
flags="-Wall -Wextra -Wpedantic -Werror -Wconversion -Wshadow -std=c11 -O2"
freestanding="-ffreestanding -fno-stack-protector -fno-tree-loop-distribute-patterns -m64 -mno-red-zone -mno-sse -mno-sse2 -mcmodel=kernel -fno-pic -fno-pie"
for part in kwin_load_config kwin_ff_guard; do
    "$cc" $flags $freestanding -I"$os/kernel" -isystem "$ssl/inc" -c "$src/$part.c" -o "$out/$part.o"
done
for mode in normal sanitized; do
    opt=
    test "$mode" = normal || opt="-O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer -fno-pie -no-pie"
    echo "guard validation: $mode"
    for name in sha2small dec32be enc32be; do
        dir=codec
        test "$name" != sha2small || dir=hash
        "$cc" -std=c11 -O2 $opt -I"$ssl/inc" -I"$ssl/src" -c "$ssl/src/$dir/$name.c" -o "$out/$name.o"
    done
    "$cc" $flags $opt -I"$os/kernel" "$src/test_load_config.c" "$src/kwin_load_config.c" "$os/kernel/kwin_pe.c" -o "$out/inspect-$mode"
    ASAN_OPTIONS=detect_leaks=0 "$out/inspect-$mode" "$core/firefox.exe" "$core/mozglue.dll"
    for rng in native deny; do
        rngflags=
        test "$rng" = native || rngflags=-DKWIN_GUARD_DENY_RDRAND
        "$cc" $flags $opt $rngflags -I"$os/kernel" -isystem "$ssl/inc" "$src/test_ff_guard.c" \
            "$src/kwin_load_config.c" "$src/kwin_ff_guard.c" "$os/kernel/kwin_pe.c" \
            "$out/sha2small.o" "$out/dec32be.o" "$out/enc32be.o" -o "$out/guard-$mode-$rng"
        ASAN_OPTIONS=detect_leaks=0 "$out/guard-$mode-$rng" "$core/firefox.exe" "$core/mozglue.dll"
    done
done
