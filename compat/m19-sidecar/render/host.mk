# Invoke from compat/gdi to reuse M18's checked VM, WM and glyph-atlas rules.
include Makefile
R := ../m19-sidecar/render
T := ../../build/m19-render
BASE := $(K)/win_gdi.c
ORIGINAL := c42214de58f790be65fdd26e3653caec30fd6d748a0858962c46901e59dcd441
COMMON := $(R)/probe.c $(filter-out test.c $(BASE),$(SRC)) $(B)/assets.o
.PHONY: render-check
render-check: $(B)/assets.o $(B)/lib.o $(B)/lib-san.o
	@mkdir -p $(T)
	@echo "$(ORIGINAL)  $(BASE)" | sha256sum -c -
	cd ../.. && patch --batch --fuzz=0 --output=build/m19-render/win_gdi.c kernel/win_gdi.c < compat/m19-sidecar/render/rastercaps.diff
	$(CC) $(CFLAGS) $(COMMON) $(BASE) $(B)/lib.o $(LD) -o $(T)/before
	@rc=0; $(T)/before || rc=$$?; test $$rc -eq 38
	$(CC) $(CFLAGS) $(COMMON) $(T)/win_gdi.c $(B)/lib.o $(LD) -o $(T)/after
	$(T)/after
	$(CC) $(CFLAGS) $(SAN) $(COMMON) $(T)/win_gdi.c $(B)/lib-san.o $(LD) -o $(T)/after-san
	ASAN_OPTIONS=detect_leaks=$(LEAKS) $(T)/after-san
	@echo "$(ORIGINAL)  $(BASE)" | sha256sum -c -
