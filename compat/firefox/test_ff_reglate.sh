#!/bin/sh
set -eu
cd "$(CDPATH= cd -- "$(dirname -- "$0")"/../.. && pwd)"
out=build/kwin-ff-reglate
mkdir -p "$out"
flags="-std=gnu11 -I. -Ikernel -Ivendor/bearssl/inc -DKWIN_FF_REGISTRY_LATE_ENABLED -Wall -Wextra -Werror -fno-pie -ffunction-sections -fdata-sections"
src="compat/firefox/test_ff_reglate.c compat/firefox/kwin_crtstrings.c compat/firefox/kwin_ff_token.c compat/firefox/kwin_ff_handles.c compat/profile/kwin_profile.c kernel/kwin_vm.c kernel/kwin_invoke.c kernel/kwin_process.c kernel/kwin_memory.c"
cc $flags -Wshadow -Wconversion -O2 -ffreestanding -mno-red-zone -mno-sse -mno-sse2 -mcmodel=kernel -fno-stack-protector -fstack-usage -c compat/firefox/kwin_ff_registry.c -o "$out"/registry.o
flags="$flags -DKWIN_VM_HOST_TEST -no-pie -Wl,--gc-sections"
cc $flags -O2 $src -o "$out"/check
"$out"/check
cc $flags -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=all $src -o "$out"/safe
ASAN_OPTIONS=detect_leaks=0:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1 "$out"/safe
