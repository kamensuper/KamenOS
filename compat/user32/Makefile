CC ?= cc
# LSan requires ptrace, which some sandboxes disallow. The fake RAM allocator also
# checks the allocation balance at process shutdown, independently of LSan.
DETECT_LEAKS ?= 0
K := ../../kernel
OUT := ../../build/kwin-user32
SOURCES := test_user32.c $(K)/win_user32.c $(K)/win_user32_bridge.S $(K)/kwin_vm.c
HEADERS := $(K)/win_user32_display.h $(K)/win_user32.h $(K)/win_gui.h $(K)/kwin_vm.h $(K)/k.h
FLAGS := -I$(K) -DKWIN_VM_HOST_TEST -std=c11 -O2 -Wall -Wextra -Werror
.PHONY: all check sanitize
all: check
$(OUT):
	mkdir -p $@
$(OUT)/host: $(SOURCES) $(HEADERS) | $(OUT)
	$(CC) $(FLAGS) $(SOURCES) -o $@
$(OUT)/san: $(SOURCES) $(HEADERS) | $(OUT)
	$(CC) $(FLAGS) -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer -fno-pie -no-pie $(SOURCES) -o $@
check: $(OUT)/host
	$<
sanitize: $(OUT)/san
	ASAN_OPTIONS=detect_leaks=$(DETECT_LEAKS):abort_on_error=1 $<
