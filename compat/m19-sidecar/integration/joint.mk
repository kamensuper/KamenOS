# Run only through combined.py, which creates disposable verified trees.
include Makefile
SIDE := ../m19-sidecar/integration
OBJ := $(B)/joint-$(KIND)
COMMON := $(filter-out test.c $(K)/win_gdi.c,$(SRC)) $(K)/win_user32_display.c $(K)/win_user32_bridge.S
FLAGS := $(CFLAGS) $(if $(filter san,$(KIND)),$(SAN))
LIB := $(B)/lib$(if $(filter san,$(KIND)),-san).o

.PHONY: joint
joint: $(B)/assets.o $(LIB)
	@mkdir -p $(OBJ)
	$(CC) $(FLAGS) -c $(SIDE)/joint.c -o $(OBJ)/joint.o
	@set -e; for src in $(COMMON); do \
		$(CC) $(FLAGS) -c $$src -o $(OBJ)/$$(basename $$src).o; \
	done
	@set -e; for name in win_gdi win_user32; do \
		$(CC) $(FLAGS) -c $(K)/$$name.c -o $(OBJ)/$$name.base; \
		$(CC) $(FLAGS) -c $(SIDE)/$$name.c -o $(OBJ)/$$name.test; \
	done
	@set -e; for mode in 0 1 2 3; do \
		u=base; g=base; \
		case $$mode in 1|3) u=test;; esac; \
		case $$mode in 2|3) g=test;; esac; \
		$(CC) $(FLAGS) $(OBJ)/*.o $(OBJ)/win_user32.$$u $(OBJ)/win_gdi.$$g \
			$(B)/assets.o $(LIB) $(LD) -o $(OBJ)/run; \
		ASAN_OPTIONS=detect_leaks=0:abort_on_error=1 $(OBJ)/run $$mode; \
	done
