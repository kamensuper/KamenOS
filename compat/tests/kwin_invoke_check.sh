#!/bin/sh
# Run from the KamenOS source root. These tests never execute guest code.
set -eu
mkdir -p build
"${CC:-cc}" -std=c11 -O2 -Wall -Wextra -Werror -DKWIN_VM_HOST_TEST -DKWIN_INVOKE_HOST_TEST -Ikernel \
  kernel/kwin_vm.c kernel/kwin_invoke.c compat/tests/kwin_vm_test.c -o build/kwin-invoke-test
build/kwin-invoke-test
