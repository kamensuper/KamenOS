#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
td=$(mktemp -d)
trap 'rm -rf "$td"' EXIT
base=(-std=gnu11 -fno-pie -no-pie -Wall -Wextra -Werror -I. -Ikernel)
sources=(compat/firefox/tests/sections.c compat/firefox/kwin_ff_handles.c compat/firefox/kwin_ff_sections.c kernel/kwin_memory.c kernel/kwin_vm.c kernel/kwin_invoke.c kernel/kwin_process.c)
cc "${base[@]}" -ffreestanding -mno-red-zone -mcmodel=kernel -fno-stack-protector -Wshadow -Wconversion -c compat/firefox/kwin_ff_sections.c -o "$td/sections.o"
cc "${base[@]}" -DKWIN_VM_HOST_TEST -O2 "${sources[@]}" -o "$td/check"
"$td/check"
cc "${base[@]}" -DKWIN_VM_HOST_TEST -O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined -fno-sanitize-recover=all "${sources[@]}" -o "$td/safe"
ASAN_OPTIONS=detect_leaks=0:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1 "$td/safe"
