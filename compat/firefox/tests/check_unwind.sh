#!/bin/bash
# Run from the KamenOS source root. The five release inputs must have been
# authenticated separately. Recheck exact SHA-256 before every test run.
set -euo pipefail
core=$(realpath "$1")
cd "$(dirname "$0")/../../.."
td=$(mktemp -d)
trap 'rm -rf "$td"' EXIT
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
base=(-std=gnu11 -fno-pie -no-pie -ffunction-sections -fdata-sections -Wl,--gc-sections -Wall -Wextra -Werror -I. -Ikernel -Ivendor/bearssl/inc -Ivendor/bearssl/src)
sources=(compat/firefox/tests/unwind.c compat/firefox/kwin_{ff_unwind,ff_live,ff_order,ff_personality,ff_five,ff_guard,crt_guard,load_config}.c compat/dll/kwin_{dll,link}.c compat/profile/kwin_profile.c kernel/kwin_{vm,pe,memory,process,invoke,static_tls}.c vendor/bearssl/src/{hash/sha2small,codec/dec32be,codec/enc32be}.c)
files=("$core"/{firefox.exe,mozglue.dll,msvcp140.dll,vcruntime140.dll,vcruntime140_1.dll})
cc "${base[@]}" -ffreestanding -mno-red-zone -mcmodel=kernel -fno-stack-protector -Wshadow -Wconversion -c compat/firefox/kwin_ff_unwind.c -o "$td/unwind.o"
cc "${base[@]}" -DKWIN_VM_HOST_TEST -O2 "${sources[@]}" -o "$td/check"
"$td/check" "${files[@]}"
cc "${base[@]}" -DKWIN_VM_HOST_TEST -O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined -fno-sanitize-recover=all "${sources[@]}" -o "$td/safe"
ASAN_OPTIONS=detect_leaks=0:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1 "$td/safe" "${files[@]}"
