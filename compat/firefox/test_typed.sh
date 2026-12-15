#!/bin/sh
# Apply over the M9 or later source root. Inputs are never copied or run.
set -eu
if [ "$#" -lt 1 ] || [ "$#" -gt 2 ] || { [ "$#" = 2 ] && [ "$2" != "--xul" ]; }; then
    echo "usage: sh compat/firefox/test_typed.sh /path/to/verified/core [--xul]" >&2
    exit 2
fi
root=$(CDPATH= cd -- "$(dirname -- "$0")"/../.. && pwd)
core=$(CDPATH= cd -- "$1" && pwd)
cd "$root"
k=${KWIN_KERNEL:-kernel}
src="compat/firefox/test_typed.c compat/firefox/kwin_pe_exports.c compat/firefox/kwin_crt_exports.c compat/delay/kwin_delay.c compat/dll/kwin_link.c"
flags="-std=c11 -I. -Wall -Wextra -Wpedantic -Werror"
if grep -q 'kwin_link_inspect(' compat/dll/kwin_link.h; then
    flags="$flags -DKWIN_HAVE_LINK_INSPECT"
fi
mkdir -p build/kwin-typed
(
    cd "$core"
    sha256sum -c - <<'HASHES'
6a6175344a8cb4215d3c5202f718531adc0c13828e36f47a13a934cee61c0c7b  firefox.exe
b70e0997bd8e7ea3e5caf90c84e33c07272e1ee11dba21ab16b596111019b2c4  mozglue.dll
7c26614e1d733892c2deac7e245ce115504b1d80592dd0a01b08e3e5a55f89ca  msvcp140.dll
d1f4225df2cd877dbf130d5668a021dce3f94118455ff5ec952061c30afc9ce7  vcruntime140.dll
a7146c08f89fe5b04541ab507cdb59ff7b44534d4ba3c668a426c6450a03434e  vcruntime140_1.dll
HASHES
    if [ "$#" = 2 ]; then
        echo 'f03eff796427769e02711488eae56fb7fd45a82f408ac84ef013ff79f9f19a17  xul.dll' | sha256sum -c -
    fi
)
shift
cc $flags -I"$k" -O2 $src "$k"/kwin_pe.c -o build/kwin-typed/check
build/kwin-typed/check "$core" "$@"
cc $flags -I"$k" -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer -no-pie \
   $src "$k"/kwin_pe.c -o build/kwin-typed/check-san
ASAN_OPTIONS=detect_leaks=0:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1 \
    build/kwin-typed/check-san "$core" "$@"
