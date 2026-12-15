#!/bin/sh
set -eu
cd "$(dirname "$0")"/../..
k=${KWIN_KERNEL:-kernel}
flags="-std=c11 -Wall -Wextra -Wpedantic -Werror -Wconversion -Wshadow"
src="compat/firefox/kwin_ntstrings.c compat/firefox/test_ntstrings.c"
mkdir -p build/kwin-ntstrings
cc $flags -I"$k" -O2 -ffreestanding -mno-red-zone -mno-sse -mno-sse2 -mcmodel=kernel \
    -fno-pie -fno-stack-protector -c compat/firefox/kwin_ntstrings.c -o build/kwin-ntstrings/ntstrings.o
cc $flags -I"$k" -DKWIN_VM_HOST_TEST -O2 $src "$k"/kwin_vm.c "$k"/kwin_invoke.c \
    "$k"/kwin_process.c -o build/kwin-ntstrings/check
build/kwin-ntstrings/check
cc $flags -I"$k" -DKWIN_VM_HOST_TEST -O1 -g -fsanitize=address,undefined \
    -fno-omit-frame-pointer -no-pie $src "$k"/kwin_vm.c "$k"/kwin_invoke.c \
    "$k"/kwin_process.c -o build/kwin-ntstrings/check-san
ASAN_OPTIONS=detect_leaks=0:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1 build/kwin-ntstrings/check-san
