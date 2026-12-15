# Recheck release metadata before any signed-input checks. No PE execution.
CC ?= cc
K := ../../kernel
B := ../../build/kwin-firefox-paths
RELEASE ?=
INPUTS ?= $(RELEASE)/verified-closure
COMMON := -std=gnu11 -Wall -Wextra -Werror -I$(K) -I../firefox -O2
HOST := $(COMMON) -DKWIN_VM_HOST_TEST -g -fno-pie -no-pie
SRC := test.c ../firefox/kwin_ff_paths.c ../firefox/kwin_ff_identity.c ../firefox/kwin_ff_handles.c \
       $(K)/kwin_vm.c $(K)/kwin_invoke.c $(K)/kwin_process.c
HDR := ../firefox/kwin_ff_paths.h ../firefox/kwin_ff_identity.h ../firefox/kwin_ff_handles.h ../firefox/kwin_ff_manifest.h \
       $(K)/kwin_process.h $(K)/kwin_process_ids.h $(K)/kwin_vm.h $(K)/kwin_invoke.h $(K)/k.h \
       ../startup/kwin_startup.h ../startup/kwin_startup.c
SAN := -O1 -fno-omit-frame-pointer -fsanitize=address,undefined -fno-sanitize-recover=all
.PHONY: check sanitize freestanding verify
check: verify $(B)/test
	$(B)/test "$(INPUTS)"
sanitize: verify $(B)/test-san
	ASAN_OPTIONS=detect_leaks=0:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1 $(B)/test-san "$(INPUTS)"
freestanding: $(B)/kwin_ff_paths.o
verify:
	@test -n "$(RELEASE)" || { echo "Set RELEASE to the authenticated Firefox installation inputs." >&2; exit 1; }
	python3 -B ../firefox-identity/manifest.py --release "$(RELEASE)" --inputs "$(INPUTS)"
$(B):
	mkdir -p $@
$(B)/kwin_ff_paths.o: ../firefox/kwin_ff_paths.c $(HDR) | $(B)
	$(CC) $(COMMON) -ffreestanding -fno-stack-protector -fno-pie -mno-red-zone -mgeneral-regs-only -mcmodel=kernel -c $< -o $@
$(B)/test: $(SRC) $(HDR) | $(B)
	$(CC) $(HOST) $(SRC) -o $@
$(B)/test-san: $(SRC) $(HDR) | $(B)
	$(CC) $(HOST) $(SAN) $(SRC) -o $@
