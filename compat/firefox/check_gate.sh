#!/bin/sh
# Usage: sh compat/firefox/check_gate.sh path/to/verified-closure [OS-root] [out]
set -eu
core=$1
os=.
out=build/kwin-gate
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
7c26614e1d733892c2deac7e245ce115504b1d80592dd0a01b08e3e5a55f89ca  msvcp140.dll
d1f4225df2cd877dbf130d5668a021dce3f94118455ff5ec952061c30afc9ce7  vcruntime140.dll
a7146c08f89fe5b04541ab507cdb59ff7b44534d4ba3c668a426c6450a03434e  vcruntime140_1.dll
HASHES
)
ssl=$os/vendor/bearssl
flags="-Wall -Wextra -Wpedantic -Werror -Wconversion -Wshadow -std=c11 -O2"
freestanding="-ffreestanding -fno-stack-protector -fno-tree-loop-distribute-patterns -m64 -mno-red-zone -mno-sse -mno-sse2 -mcmodel=kernel -fno-pic -fno-pie"
"$cc" $flags $freestanding -I"$os/kernel" -isystem "$ssl/inc" -c "$src/kwin_ff_gate.c" -o "$out/kwin_ff_gate.o"
if nm -u "$out/kwin_ff_gate.o" | grep -Eq 'kwin_(arch|enter|trap|schedule)'; then exit 1; fi
for mode in normal sanitized; do
    opt=
    test "$mode" = normal || opt="-O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer -fno-pie -no-pie"
    echo "gate: $mode"
    for name in sha2small dec32be enc32be; do
        dir=codec
        test "$name" != sha2small || dir=hash
        "$cc" -std=c11 -O2 $opt -I"$ssl/inc" -I"$ssl/src" -c "$ssl/src/$dir/$name.c" -o "$out/$name.o"
    done
    for rng in native deny; do
        rngflags=
        test "$rng" = native || rngflags=-DKWIN_GUARD_DENY_RDRAND
        "$cc" $flags $opt $rngflags -DKWIN_VM_HOST_TEST -I"$os/kernel" -isystem "$ssl/inc" "$src/test_ff_gate.c" \
            "$src/kwin_load_config.c" "$src/kwin_ff_guard.c" "$src/kwin_crt_guard.c" "$src/kwin_ff_five.c" \
            "$src/kwin_ff_gate.c" "$os/kernel/kwin_vm.c" "$os/kernel/kwin_pe.c" "$out/sha2small.o" "$out/dec32be.o" "$out/enc32be.o" -o "$out/test-$mode-$rng"
        ASAN_OPTIONS=detect_leaks=0 "$out/test-$mode-$rng" "$core/firefox.exe" "$core/mozglue.dll" \
            "$core/msvcp140.dll" "$core/vcruntime140.dll" "$core/vcruntime140_1.dll"
    done
done
