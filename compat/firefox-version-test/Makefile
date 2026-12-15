# Read-only checks on the caller's verified Firefox inputs; no PE execution.
CC ?= cc
K := ../../kernel
B := ../../build/kwin-version-test
RELEASE ?=
INPUTS ?= $(RELEASE)/verified-inputs
COMMON := -std=gnu11 -Wall -Wextra -Werror -I$(K) -I../firefox -O2
HOST := $(COMMON) -DKWIN_VM_HOST_TEST -g -fno-pie -no-pie
SRC := test.c ../firefox/kwin_version.c $(K)/kwin_pe.c $(K)/kwin_vm.c $(K)/kwin_invoke.c
HDR := ../firefox/kwin_version.h $(K)/kwin_pe.h $(K)/kwin_vm.h $(K)/kwin_invoke.h $(K)/k.h
SAN := -O1 -fno-omit-frame-pointer -fsanitize=address,undefined -fno-sanitize-recover=all
.PHONY: check sanitize freestanding verify
check: verify $(B)/test
	$(B)/test "$(INPUTS)/firefox.exe" "$(INPUTS)/mozglue.dll"
sanitize: verify $(B)/test-san
	ASAN_OPTIONS=detect_leaks=0 $(B)/test-san "$(INPUTS)/firefox.exe" "$(INPUTS)/mozglue.dll"
freestanding: $(B)/kwin_version.o
verify:
	@test -n "$(RELEASE)" || { echo "Set RELEASE to the authenticated Firefox installation inputs." >&2; exit 1; }
	python3 -B ../firefox-acceptance/prepare.py --release "$(RELEASE)" --output "$(INPUTS)" --verify-only >/dev/null
$(B):
	mkdir -p $@
$(B)/kwin_version.o: ../firefox/kwin_version.c $(HDR) | $(B)
	$(CC) $(COMMON) -ffreestanding -fno-stack-protector -fno-pie -mno-red-zone -mgeneral-regs-only -mcmodel=kernel -c $< -o $@
$(B)/test: $(SRC) $(HDR) | $(B)
	$(CC) $(HOST) $(SRC) -o $@
$(B)/test-san: $(SRC) $(HDR) | $(B)
	$(CC) $(HOST) $(SAN) $(SRC) -o $@

