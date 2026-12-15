#!/bin/sh
# Apply over the FX snapshot-enabled source root. No PE is executed or modified.
set -eu
if [ "$#" -gt 1 ]; then
    echo "usage: sh compat/firefox/test_crttrans.sh [/path/to/verified/core]" >&2
    exit 2
fi
root=$(CDPATH= cd -- "$(dirname -- "$0")"/../.. && pwd)
if [ "$#" = 1 ]; then
    core=$(CDPATH= cd -- "$1" && pwd)
    (
        cd "$core"
        sha256sum -c - <<'HASHES'
6a6175344a8cb4215d3c5202f718531adc0c13828e36f47a13a934cee61c0c7b  firefox.exe
b70e0997bd8e7ea3e5caf90c84e33c07272e1ee11dba21ab16b596111019b2c4  mozglue.dll
7c26614e1d733892c2deac7e245ce115504b1d80592dd0a01b08e3e5a55f89ca  msvcp140.dll
d1f4225df2cd877dbf130d5668a021dce3f94118455ff5ec952061c30afc9ce7  vcruntime140.dll
a7146c08f89fe5b04541ab507cdb59ff7b44534d4ba3c668a426c6450a03434e  vcruntime140_1.dll
HASHES
    )
    set -- "$core"
fi
cd "$root"
k=${KWIN_KERNEL:-kernel}
if ! grep -q 'kwin_memory_owned_by(' "$k"/kwin_memory.h; then
    echo "Missing memory owner check: apply compat/firefox/crt-memory-owner.patch to your own source copy" >&2
    exit 1
fi
flags="-std=c11 -I. -Wall -Wextra -Wpedantic -Werror -Wconversion -Wshadow"
src="compat/firefox/test_crttrans.c compat/firefox/kwin_crtstrings.c compat/firefox/kwin_crttrans.c compat/firefox/kwin_crtmath.c compat/firefox/kwin_crtinit.c compat/firefox/kwin_crtcompute.c"
if [ "$#" = 1 ]; then
    flags="$flags -DKWIN_CRT_GRAPH"
    if grep -q 'kwin_link_inspect(' compat/dll/kwin_link.h; then
        flags="$flags -DKWIN_HAVE_LINK_INSPECT"
    fi
    src="$src compat/dll/kwin_link.c $k/kwin_pe.c"
fi
mkdir -p build/kwin-crttrans
out=build/kwin-crttrans
cc $flags -I"$k" -O2 -ffreestanding -mno-red-zone -mno-sse -mno-sse2 -mcmodel=kernel \
    -fno-pie -fno-stack-protector -fstack-usage -c compat/firefox/kwin_crttrans.c -o "$out"/crttrans.o
cc $flags -I"$k" -O2 -ffreestanding -mno-red-zone -m80387 -msse -msse2 -mfpmath=sse \
    -fno-math-errno -fno-builtin -mcmodel=kernel -fno-pie -fno-stack-protector -fstack-usage \
    -c compat/firefox/kwin_crtcompute.c -o "$out"/crtcompute.o
if nm -u "$out"/crtcompute.o | grep -vE ' (memcpy|memset)$'; then
    echo "Unexpected dependency from freestanding numerical implementation" >&2
    exit 1
fi
cc $flags -I"$k" -DKWIN_VM_HOST_TEST -O2 $src "$k"/kwin_vm.c "$k"/kwin_invoke.c \
    "$k"/kwin_process.c "$k"/kwin_memory.c -lm -o "$out"/check
"$out"/check "$@"
cc $flags -I"$k" -DKWIN_VM_HOST_TEST -O1 -g -fsanitize=address,undefined \
    -fno-omit-frame-pointer -no-pie $src "$k"/kwin_vm.c "$k"/kwin_invoke.c \
    "$k"/kwin_process.c "$k"/kwin_memory.c -lm -o "$out"/check-san
ASAN_OPTIONS=detect_leaks=0:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1 "$out"/check-san "$@"
