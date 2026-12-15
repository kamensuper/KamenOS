#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
td=$(mktemp -d)
trap 'rm -f -- "$td/check"; rmdir -- "$td"' EXIT
base=(-std=c11 -I kernel -Wall -Wextra -Werror -fno-builtin compat/firefox/tests/irq_guard.c -o "$td/check")
cc "${base[@]}" -O2
"$td/check"
cc "${base[@]}" -O1 -no-pie -fno-omit-frame-pointer -fsanitize=address,undefined
ASAN_OPTIONS=detect_leaks=0 "$td/check"
