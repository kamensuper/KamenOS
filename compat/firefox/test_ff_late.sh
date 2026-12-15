#!/bin/sh
# Apply over the verified four-image launcher with private scratch. No PE is executed or modified.
set -eu
if [ "$#" != 1 ]; then
    echo "usage: sh compat/firefox/test_ff_late.sh /path/to/verified/core" >&2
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
set -eu
out=build/kwin-ff-late
mkdir -p "$out"
flags="-std=gnu11 -I. -Ikernel -Ivendor/bearssl/inc -Ivendor/bearssl/src -Wall -Wextra -Werror -fno-pie -no-pie -ffunction-sections -fdata-sections -Wl,--gc-sections"
src="compat/firefox/test_ff_late.c compat/firefox/kwin_crtstrings.c compat/firefox/kwin_ff_late.c compat/firefox/kwin_ff_folders.c compat/firefox/kwin_ff_handles.c compat/firefox/kwin_ff_identity.c compat/firefox/kwin_ff_scratch_core.c compat/firefox/kwin_ff_token.c compat/firefox/kwin_ff_registry.c compat/profile/kwin_profile.c compat/delay/kwin_delay.c compat/dll/kwin_link.c compat/dll/kwin_dll.c compat/dll/kwin_dll_vm.c kernel/kwin_userobjects.c kernel/kwin_winrt.c kernel/kwin_pe.c kernel/kwin_vm.c kernel/kwin_invoke.c kernel/kwin_process.c kernel/kwin_memory.c vendor/bearssl/src/hash/sha2small.c vendor/bearssl/src/codec/dec32be.c vendor/bearssl/src/codec/enc32be.c"
if [ "${KWIN_FF_REGISTRY_LATE_ENABLED:-0}" = 1 ]; then
    flags="$flags -DKWIN_FF_REGISTRY_LATE_ENABLED"
fi
cc $flags -Wshadow -Wconversion -O2 -ffreestanding -mno-red-zone -mno-sse -mno-sse2 -mcmodel=kernel -fno-stack-protector -fstack-usage -c compat/firefox/kwin_ff_late.c -o "$out"/late.o
cc $flags -DKWIN_VM_HOST_TEST -O2 $src -o "$out"/check
"$out"/check "$core"
cc $flags -DKWIN_VM_HOST_TEST -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=all $src -o "$out"/safe
ASAN_OPTIONS=detect_leaks=0:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1 "$out"/safe "$core"
