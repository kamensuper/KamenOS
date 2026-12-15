# From the source root: make -C compat/gdi -f ../firefox/tests/ff_gdi.mk check-gdi-bridge
include Makefile
SRC_BRIDGE := ../firefox/tests/ff_gdi.c ../firefox/kwin_ff_gdi.c $(filter-out test.c,$(SRC)) \
              $(K)/kwin_process.c $(K)/kwin_invoke.c
FLAGS_BRIDGE := $(CFLAGS) -DKWIN_FF_GUI_ENABLED -DKWIN_FF_GDI_ENABLED
.PHONY: check-gdi-bridge
check-gdi-bridge: $(B)/assets.o $(B)/lib.o $(B)/lib-san.o
	$(CC) $(FLAGS_BRIDGE) $(SRC_BRIDGE) $(B)/assets.o $(B)/lib.o $(LD) -o $(B)/test-bridge
	$(B)/test-bridge
	$(CC) $(FLAGS_BRIDGE) $(SAN) $(SRC_BRIDGE) $(B)/assets.o $(B)/lib-san.o $(LD) -o $(B)/test-bridge-san
	ASAN_OPTIONS=detect_leaks=$(LEAKS) $(B)/test-bridge-san
