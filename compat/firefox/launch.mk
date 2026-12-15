# Signed, isolated launcher attempt. A regular build never includes a Mozilla binary.
KWIN_FIREFOX ?= 0
KWIN_FF_WORKER ?= 0
KWIN_FF_CRT_WORKER ?= 0
KWIN_FF_TRIO ?= 0
KWIN_FF_MOZ ?= 0
KWIN_FF_EXE ?= 0
ifeq ($(KWIN_FF_EXE),1)
ifneq ($(KWIN_FF_MOZ),1)
$(error The five-image profile requires the scheduled Mozilla provider bank)
endif
endif
ifeq ($(KWIN_FF_MOZ),1)
ifneq ($(KWIN_FF_TRIO),1)
$(error The Mozilla DLL profile requires scheduled trio providers)
endif
endif
KWIN_FF_WORKER_OBJECTS := build/kwin-browser/kwin_ff_duo.o build/kwin-browser/kwin_ff_duo.S.o build/kwin-browser/kwin_ff_cs.o build/kwin-browser/kwin_ff_wait.o build/kwin-browser/kwin_ff_live.o
$(KWIN_FF_WORKER_OBJECTS) build/kwin_enter.o: build/kwin-firefox-mode
KWIN_FF_LEAF ?= 0
ifeq ($(KWIN_FIREFOX),1)
ifneq ($(filter 1,$(KWIN_GUI) $(KWIN_DLL) $(KWIN_TLS) $(KWIN_APISET)),)
$(error Use an isolated KWIN_FIREFOX=1 build, not a combination of lab builds)
endif
build/main.o: CFLAGS += -DKWIN_FIREFOX_ENABLED
build/kwin_enter.o: private CFLAGS += -DKWIN_FF_IRQ_WITNESS
build/kwin_enter.o: kernel/kwin_irq_guard.h
KWIN_FF_OBJ := build/kwin-browser/launcher.o build/kwin-browser/config.o build/kwin-browser/exports.o \
    build/kwin-browser/delay.o build/kwin-browser/dll.o build/kwin-browser/contracts.o \
    build/kwin-browser/link.o build/kwin-browser/signed.o
KWIN_FF_OBJ += build/kwin-browser/kwin_ff_guard.o build/kwin-browser/kwin_crt_guard.o build/kwin-browser/kwin_crt_exports.o build/kwin-browser/kwin_version.o build/kwin-browser/kwin_ff_handles.o build/kwin-browser/kwin_profile.o
build/kwin-browser/kwin_ff_guard.o: compat/firefox/kwin_ff_guard.c
build/kwin-browser/kwin_crt_guard.o: compat/firefox/kwin_crt_guard.c
build/kwin-browser/kwin_crt_exports.o: compat/firefox/kwin_crt_exports.c
build/kwin-browser/kwin_version.o: compat/firefox/kwin_version.c
build/kwin-browser/kwin_ff_handles.o: compat/firefox/kwin_ff_handles.c
build/kwin-browser/kwin_profile.o: compat/profile/kwin_profile.c
KWIN_FF_OBJ += build/kwin-browser/kwin_ff_five.o build/kwin-browser/kwin_ntstrings.o build/kwin-browser/kwin_ff_directories.o
build/kwin-browser/kwin_ff_five.o: compat/firefox/kwin_ff_five.c
build/kwin-browser/kwin_ntstrings.o: compat/firefox/kwin_ntstrings.c
build/kwin-browser/kwin_ff_directories.o: compat/firefox/kwin_ff_directories.c
KWIN_FF_OBJ += build/kwin-browser/kwin_ff_wait.o build/kwin-browser/kwin_ff_identity.o
build/kwin-browser/kwin_ff_wait.o: compat/firefox/kwin_ff_wait.c
KWIN_FF_OBJ += build/kwin-browser/kwin_ff_job.o
build/kwin-browser/kwin_ff_job.o: compat/firefox/kwin_ff_job.c
KWIN_FF_OBJ += build/kwin-browser/kwin_ff_token.o
build/kwin-browser/kwin_ff_token.o: compat/firefox/kwin_ff_token.c
KWIN_FF_OBJ += build/kwin-browser/kwin_ff_policy.o
build/kwin-browser/kwin_ff_policy.o: compat/firefox/kwin_ff_policy.c
build/kwin-browser/kwin_ff_identity.o: compat/firefox/kwin_ff_identity.c
KWIN_FF_OBJ += build/kwin-browser/kwin_ff_filemeta.o
KWIN_FF_OBJ += build/kwin-browser/kwin_ff_find.o
build/kwin-browser/kwin_ff_filemeta.o: compat/firefox/kwin_ff_filemeta.c
build/kwin-browser/kwin_ff_find.o: compat/firefox/kwin_ff_find.c
KWIN_FF_OBJ += build/kwin-browser/kwin_ff_scratch.o build/kwin-browser/kwin_ff_scratch_core.o
build/kwin-browser/kwin_ff_scratch.o: compat/firefox/kwin_ff_scratch.c
build/kwin-browser/kwin_ff_scratch_core.o: compat/firefox/kwin_ff_scratch_core.c
KWIN_FF_OBJ += build/kwin-browser/kwin_ff_srw.o build/kwin-browser/kwin_crtstrings.o
build/kwin-browser/kwin_ff_srw.o: compat/firefox/kwin_ff_srw.c
KWIN_FF_OBJ += build/kwin-browser/kwin_ff_cs.o
build/kwin-browser/kwin_ff_cs.o: compat/firefox/kwin_ff_cs.c
KWIN_FF_OBJ += build/kwin-browser/kwin_ff_personality.o
build/kwin-browser/kwin_ff_personality.o: compat/firefox/kwin_ff_personality.c
KWIN_FF_OBJ += build/kwin-browser/kwin_ff_registry.o
build/kwin-browser/kwin_ff_registry.o: compat/firefox/kwin_ff_registry.c
KWIN_FF_OBJ += build/kwin-browser/kwin_ff_search.o build/kwin-browser/dll_vm.o
build/kwin-browser/kwin_ff_search.o: compat/firefox/kwin_ff_search.c
build/kwin-browser/dll_vm.o: compat/dll/kwin_dll_vm.c
KWIN_FF_OBJ += build/kwin-browser/kwin_ff_bootstrap.o
build/kwin-browser/kwin_ff_bootstrap.o: compat/firefox/kwin_ff_bootstrap.c
KWIN_FF_OBJ += build/kwin-browser/kwin_ff_local.o
build/kwin-browser/kwin_ff_local.o: compat/firefox/kwin_ff_local.c
build/kwin-browser/kwin_crtstrings.o: compat/firefox/kwin_crtstrings.c
KWIN_FF_OBJ += build/kwin-browser/kwin_crtconvert.o
build/kwin-browser/kwin_crtconvert.o: compat/firefox/kwin_crtconvert.c
KWIN_FF_OBJ += build/kwin-browser/kwin_crtargs.o
build/kwin-browser/kwin_crtargs.o: compat/firefox/kwin_crtargs.c
KWIN_FF_OBJ += build/kwin-browser/kwin_crttrans.o
build/kwin-browser/kwin_crttrans.o: compat/firefox/kwin_crttrans.c
KWIN_FF_OBJ += build/kwin-browser/kwin_crtcompute.o
build/kwin-browser/kwin_crtcompute.o: compat/firefox/kwin_crtcompute.c
build/kwin-browser/kwin_crtcompute.o: CFLAGS += $(FPFLAGS) -fno-builtin
KWIN_FF_OBJ += build/kwin-browser/kwin_crtpolicy.o
build/kwin-browser/kwin_crtpolicy.o: compat/firefox/kwin_crtpolicy.c
KWIN_FF_OBJ += build/kwin-browser/kwin_crtpath.o
build/kwin-browser/kwin_crtpath.o: compat/firefox/kwin_crtpath.c
KWIN_FF_OBJ += build/kwin-browser/kwin_crtmath.o
build/kwin-browser/kwin_crtmath.o: compat/firefox/kwin_crtmath.c
KWIN_FF_OBJ += build/kwin-browser/kwin_crtio.o
build/kwin-browser/kwin_crtio.o: compat/firefox/kwin_crtio.c
KWIN_FF_OBJ += build/kwin-browser/kwin_crttime.o
build/kwin-browser/kwin_crttime.o: compat/firefox/kwin_crttime.c
KWIN_FF_OBJ += build/kwin-browser/kwin_crtlocale.o
build/kwin-browser/kwin_crtlocale.o: compat/firefox/kwin_crtlocale.c
KWIN_FF_OBJ += build/kwin-browser/kwin_crtfmt.o
build/kwin-browser/kwin_crtfmt.o: compat/firefox/kwin_crtfmt.c
KWIN_FF_OBJ += build/kwin-browser/kwin_crtinit.o
build/kwin-browser/kwin_crtinit.o: compat/firefox/kwin_crtinit.c
KWIN_FF_OBJ += build/kwin-browser/kwin_crtenv.o
build/kwin-browser/kwin_crtenv.o: compat/firefox/kwin_crtenv.c
KWIN_FF_OBJ += build/kwin-browser/kwin_ff_sections.o build/kwin-browser/kwin_ff_psapi.o build/kwin-browser/kwin_ff_paths.o build/kwin-browser/kwin_ff_query.o build/kwin-browser/kwin_ff_gate.o
build/kwin-browser/kwin_ff_sections.o: compat/firefox/kwin_ff_sections.c
build/kwin-browser/kwin_ff_psapi.o: compat/firefox/kwin_ff_psapi.c
build/kwin-browser/kwin_ff_paths.o: compat/firefox/kwin_ff_paths.c
build/kwin-browser/kwin_ff_query.o: compat/firefox/kwin_ff_query.c
build/kwin-browser/kwin_ff_gate.o: compat/firefox/kwin_ff_gate.c
KWIN_FF_OBJ += build/kwin-browser/kwin_ff_order.o build/kwin-browser/kwin_ff_live.o
build/kwin-browser/kwin_ff_order.o: compat/firefox/kwin_ff_order.c
build/kwin-browser/kwin_ff_live.o: compat/firefox/kwin_ff_live.c
KWIN_FF_OBJ += build/kwin-browser/kwin_ff_unwind.o
build/kwin-browser/kwin_ff_unwind.o: compat/firefox/kwin_ff_unwind.c
KWIN_FF_OBJ += build/kwin-browser/kwin_ff_runtime.o
build/kwin-browser/kwin_ff_runtime.o: compat/firefox/kwin_ff_runtime.c
ifeq ($(KWIN_FF_TRIO),1)
ifneq ($(filter 1,$(KWIN_FF_DUO) $(KWIN_FF_LEAF) $(KWIN_FF_WORKER) $(KWIN_FF_CRT_WORKER)),)
$(error The trio requires its own kernel and boot token)
endif
KWIN_FF_OBJ := $(filter-out build/kwin-browser/launcher.o,$(KWIN_FF_OBJ))
KWIN_FF_OBJ += build/kwin-browser/trio_launcher.o build/kwin-browser/kwin_ff_trio.o \
    build/kwin-browser/kwin_ff_trio_run.o build/kwin-browser/kwin_ff_pair.o \
    build/kwin-browser/kwin_ff_pool.o build/kwin-browser/kwin_ff_thread.o build/kwin-browser/kwin_ff_relay.o
build/kwin-browser/trio_launcher.o: compat/firefox/launcher.c
build/kwin-browser/kwin_ff_trio.o: compat/firefox/kwin_ff_trio.c compat/firefox/kwin_ff_trio_imports.inc
build/kwin-browser/kwin_ff_trio_run.o: compat/firefox/kwin_ff_trio_run.c
build/kwin-browser/kwin_ff_pair.o: compat/firefox/kwin_ff_pair.c
build/kwin-browser/kwin_ff_pool.o: compat/firefox/kwin_ff_pool.c
build/kwin-browser/kwin_ff_thread.o: compat/firefox/kwin_ff_thread.c
build/kwin-browser/kwin_ff_relay.o: compat/threads/kwin_threads.c compat/threads/kwin_threads.h
ifeq ($(KWIN_FF_MOZ),1)
KWIN_FF_OBJ := $(filter-out build/kwin-browser/trio_launcher.o build/kwin-browser/kwin_ff_trio_run.o,$(KWIN_FF_OBJ))
KWIN_FF_OBJ += build/kwin-browser/quad_launcher.o build/kwin-browser/kwin_ff_moz.o \
    build/kwin-browser/kwin_ff_quad.o build/kwin-browser/kwin_ff_delay.o
build/kwin-browser/quad_launcher.o: compat/firefox/launcher.c
build/kwin-browser/kwin_ff_moz.o: compat/firefox/kwin_ff_moz.c compat/firefox/kwin_ff_moz_imports.inc
build/kwin-browser/kwin_ff_quad.o: compat/firefox/kwin_ff_quad.c
build/kwin-browser/kwin_ff_delay.o: compat/firefox/kwin_ff_delay.c compat/firefox/kwin_ff_winmm.h
ifeq ($(KWIN_FF_EXE),1)
KWIN_FF_OBJ := $(filter-out build/kwin-browser/quad_launcher.o build/kwin-browser/kwin_ff_quad.o build/kwin-browser/kwin_ff_delay.o,$(KWIN_FF_OBJ))
KWIN_FF_OBJ += build/kwin-browser/exe_launcher.o build/kwin-browser/kwin_ff_main.o \
    build/kwin-browser/kwin_ff_exe.o build/kwin-browser/kwin_ff_late.o \
    build/kwin-browser/kwin_ff_folders.o build/kwin-browser/kwin_ff_childlock.o
build/kwin-browser/exe_launcher.o: compat/firefox/launcher.c
build/kwin-browser/kwin_ff_main.o: compat/firefox/kwin_ff_main.c compat/firefox/kwin_ff_main_imports.inc
build/kwin-browser/kwin_ff_exe.o: compat/firefox/kwin_ff_exe.c
build/kwin-browser/kwin_ff_late.o: compat/firefox/kwin_ff_late.c compat/firefox/kwin_ff_winmm.h
build/kwin-browser/kwin_ff_folders.o: compat/firefox/kwin_ff_folders.c
build/kwin-browser/kwin_ff_childlock.o: compat/firefox/kwin_ff_childlock.c
$(filter-out build/kwin-browser/signed.o,$(KWIN_FF_OBJ)) build/main.o: private CFLAGS += -DKWIN_FF_EXE_ENABLED -DKWIN_FF_REGISTRY_LATE_ENABLED
endif
$(filter-out build/kwin-browser/signed.o,$(KWIN_FF_OBJ)) build/main.o: private CFLAGS += -DKWIN_FF_MOZ_ENABLED
endif
$(filter-out build/kwin-browser/signed.o,$(KWIN_FF_OBJ)) build/main.o: private CFLAGS += -DKWIN_FF_TRIO_ENABLED -DKWIN_FF_POOL_ENABLED -DKWIN_FF_WAIT_SCHEDULER
build/kwin_enter.o: CFLAGS += -DKWIN_THREAD_LAB_ENABLED
else ifeq ($(KWIN_FF_DUO),1)
ifeq ($(KWIN_FF_LEAF),1)
$(error The single and paired runtime witnesses require separate binaries)
endif
build/main.o build/kwin-browser/duo_launcher.o: CFLAGS += -DKWIN_FF_DUO_ENABLED
KWIN_FF_OBJ := $(filter-out build/kwin-browser/launcher.o,$(KWIN_FF_OBJ))
KWIN_FF_OBJ += build/kwin-browser/duo_launcher.o build/kwin-browser/kwin_ff_duo.o build/kwin-browser/kwin_ff_pair.o
build/kwin-browser/duo_launcher.o: compat/firefox/launcher.c
build/kwin-browser/kwin_ff_duo.o: compat/firefox/kwin_ff_duo.c
build/kwin-browser/kwin_ff_pair.o: compat/firefox/kwin_ff_pair.c
ifeq ($(KWIN_FF_WORKER),1)
KWIN_FF_OBJ += build/kwin-browser/kwin_ff_relay.o
ifeq ($(KWIN_FF_CRT_WORKER),1)
KWIN_FF_OBJ += build/kwin-browser/kwin_ff_spawnproof.o build/kwin-browser/kwin_ff_thread.o
build/kwin-browser/kwin_ff_spawnproof.o: compat/firefox/kwin_ff_spawnproof.c
build/kwin-browser/kwin_ff_thread.o: compat/firefox/kwin_ff_thread.c
$(KWIN_FF_WORKER_OBJECTS) build/kwin-browser/kwin_ff_spawnproof.o build/kwin-browser/kwin_ff_thread.o: CFLAGS += -DKWIN_FF_CRT_WORKER -DKWIN_FF_WAIT_SCHEDULER
else
KWIN_FF_OBJ += build/kwin-browser/kwin_ff_worker.o
build/kwin-browser/kwin_ff_worker.o: compat/firefox/kwin_ff_worker.c
endif
build/kwin-browser/kwin_ff_relay.o: compat/threads/kwin_threads.c compat/threads/kwin_threads.h
$(KWIN_FF_WORKER_OBJECTS) build/kwin-browser/kwin_ff_worker.o build/kwin-browser/kwin_ff_relay.o: CFLAGS += -DKWIN_FF_DUO_WORKER -DKWIN_FF_WAIT_SCHEDULER
build/kwin_enter.o: CFLAGS += -DKWIN_THREAD_LAB_ENABLED
endif
else ifeq ($(KWIN_FF_LEAF),1)
build/main.o build/kwin-browser/leaf_launcher.o: CFLAGS += -DKWIN_FF_LEAF_ENABLED
KWIN_FF_OBJ := $(filter-out build/kwin-browser/launcher.o,$(KWIN_FF_OBJ))
KWIN_FF_OBJ += build/kwin-browser/leaf_launcher.o build/kwin-browser/kwin_ff_leaf.o
build/kwin-browser/leaf_launcher.o: compat/firefox/launcher.c
build/kwin-browser/kwin_ff_leaf.o: compat/firefox/kwin_ff_leaf.c
else
build/kwin-browser/launcher.o: compat/firefox/launcher.c
endif
build/kwin-browser/config.o: compat/firefox/kwin_load_config.c
build/kwin-browser/exports.o: compat/firefox/kwin_pe_exports.c
build/kwin-browser/delay.o: compat/delay/kwin_delay.c
build/kwin-browser/dll.o: compat/dll/kwin_dll.c
build/kwin-browser/contracts.o: compat/apiset/kwin_apiset.c compat/apiset/contracts.inc
build/kwin-browser/link.o: compat/dll/kwin_link.c
$(filter-out build/kwin-browser/signed.o,$(KWIN_FF_OBJ)): compat/firefox/launch.mk $(wildcard compat/firefox/*.h compat/dll/*.h compat/delay/*.h compat/apiset/*.h compat/profile/*.h kernel/*.h)
	@mkdir -p $(@D)
	$(CC) $(CFLAGS) -Werror -c $(filter %.c,$^) -o $@
build/kwin-browser/signed.o: kwin-force compat/firefox/embed.py compat/firefox-acceptance/prepare.py
	python3 -B compat/firefox/embed.py "$(FF_RELEASE)" "$(FF_INPUTS)" build/kwin-browser
KWIN_FF_OBJ += build/kwin-browser/kwin_ff_control.S.o
build/kwin-browser/kwin_ff_control.S.o: compat/firefox/kwin_ff_control.S
	@mkdir -p $(@D)
	$(CC) $(CFLAGS) -Werror -c $< -o $@
ifeq ($(KWIN_FF_LEAF),1)
KWIN_FF_OBJ += build/kwin-browser/kwin_ff_leaf.S.o
build/kwin-browser/kwin_ff_leaf.S.o: compat/firefox/kwin_ff_leaf.S
	@mkdir -p $(@D)
	$(CC) $(CFLAGS) -Werror -c $< -o $@
endif
ifeq ($(KWIN_FF_DUO),1)
KWIN_FF_OBJ += build/kwin-browser/kwin_ff_duo.S.o
build/kwin-browser/kwin_ff_duo.S.o: compat/firefox/kwin_ff_duo.S compat/firefox/kwin_ff_worker.inc compat/firefox/kwin_ff_spawnproof.inc
	@mkdir -p $(@D)
	$(CC) $(CFLAGS) -Werror -c $(filter %.S,$^) -o $@
endif
ifeq ($(KWIN_FF_MOZ),1)
ifeq ($(KWIN_FF_EXE),1)
KWIN_FF_OBJ += build/kwin-browser/kwin_ff_exe.S.o
build/kwin-browser/kwin_ff_exe.S.o: compat/firefox/kwin_ff_exe.S
	@mkdir -p $(@D)
	$(CC) $(CFLAGS) -Werror -c $(filter %.S,$^) -o $@
endif
KWIN_FF_OBJ += build/kwin-browser/kwin_ff_quad.S.o
build/kwin-browser/kwin_ff_quad.S.o: compat/firefox/kwin_ff_quad.S
	@mkdir -p $(@D)
	$(CC) $(CFLAGS) -Werror -c $(filter %.S,$^) -o $@
else ifeq ($(KWIN_FF_TRIO),1)
KWIN_FF_OBJ += build/kwin-browser/kwin_ff_trio.S.o
build/kwin-browser/kwin_ff_trio.S.o: compat/firefox/kwin_ff_trio.S
	@mkdir -p $(@D)
	$(CC) $(CFLAGS) -Werror -c $(filter %.S,$^) -o $@
endif
# All namespace clients and scheduler objects must change in lockstep.
$(filter-out build/kwin-browser/signed.o,$(KWIN_FF_OBJ)): build/kwin-firefox-mode
OBJ += $(KWIN_FF_OBJ)
build/kamenos.elf: $(KWIN_FF_OBJ)
endif
build/kwin-firefox-mode: kwin-force
	@[ "$$(cat "$@" 2>/dev/null)" = "$(KWIN_FIREFOX):$(KWIN_FF_LEAF):$(KWIN_FF_DUO):$(KWIN_FF_WORKER):$(KWIN_FF_CRT_WORKER):$(KWIN_FF_TRIO):$(KWIN_FF_MOZ):$(KWIN_FF_EXE)" ] || printf '%s\n' "$(KWIN_FIREFOX):$(KWIN_FF_LEAF):$(KWIN_FF_DUO):$(KWIN_FF_WORKER):$(KWIN_FF_CRT_WORKER):$(KWIN_FF_TRIO):$(KWIN_FF_MOZ):$(KWIN_FF_EXE)" > "$@"
build/main.o: build/kwin-firefox-mode
.PHONY: kwin-firefox-iso
kwin-firefox-iso:
	$(MAKE) KWIN_FIREFOX=1 KWIN_FF_LEAF=0 KWIN_FF_DUO=0 build/kamenos.elf build/rootfs.img
	sh compat/package-probe.sh build/kamenos-win64-firefox.iso compat/firefox/kwin-firefox.conf

.PHONY: kwin-firefox-leaf-iso
kwin-firefox-leaf-iso:
	$(MAKE) KWIN_FIREFOX=1 KWIN_FF_LEAF=1 KWIN_FF_DUO=0 build/kamenos.elf build/rootfs.img
	sh compat/package-probe.sh build/kamenos-win64-leaf.iso compat/firefox/kwin-ff-leaf.conf

.PHONY: kwin-firefox-duo-iso
kwin-firefox-duo-iso:
	$(MAKE) KWIN_FIREFOX=1 KWIN_FF_LEAF=0 KWIN_FF_DUO=1 build/kamenos.elf build/rootfs.img
	sh compat/package-probe.sh build/kamenos-win64-duo.iso compat/firefox/kwin-ff-duo.conf

.PHONY: kwin-firefox-worker-iso
kwin-firefox-worker-iso:
	$(MAKE) KWIN_FIREFOX=1 KWIN_FF_LEAF=0 KWIN_FF_DUO=1 KWIN_FF_WORKER=1 build/kamenos.elf build/rootfs.img
	sh compat/package-probe.sh build/kamenos-win64-worker.iso compat/firefox/kwin-ff-duo.conf

.PHONY: kwin-firefox-spawn-iso
kwin-firefox-spawn-iso:
	$(MAKE) KWIN_FIREFOX=1 KWIN_FF_LEAF=0 KWIN_FF_DUO=1 KWIN_FF_WORKER=1 KWIN_FF_CRT_WORKER=1 build/kamenos.elf build/rootfs.img
	sh compat/package-probe.sh build/kamenos-win64-spawn.iso compat/firefox/kwin-ff-duo.conf

.PHONY: kwin-firefox-trio-iso
kwin-firefox-trio-iso:
	$(MAKE) KWIN_FIREFOX=1 KWIN_FF_LEAF=0 KWIN_FF_DUO=0 KWIN_FF_WORKER=0 KWIN_FF_CRT_WORKER=0 KWIN_FF_TRIO=1 build/kamenos.elf build/rootfs.img
	sh compat/package-probe.sh build/kamenos-win64-trio.iso compat/firefox/kwin-ff-trio.conf

.PHONY: kwin-firefox-moz-iso
kwin-firefox-moz-iso:
	$(MAKE) KWIN_FIREFOX=1 KWIN_FF_LEAF=0 KWIN_FF_DUO=0 KWIN_FF_WORKER=0 KWIN_FF_CRT_WORKER=0 KWIN_FF_TRIO=1 KWIN_FF_MOZ=1 build/kamenos.elf build/rootfs.img
	sh compat/package-probe.sh build/kamenos-win64-moz.iso compat/firefox/kwin-ff-moz.conf

.PHONY: kwin-firefox-exe-iso
kwin-firefox-exe-iso:
	$(MAKE) KWIN_FIREFOX=1 KWIN_FF_LEAF=0 KWIN_FF_DUO=0 KWIN_FF_WORKER=0 KWIN_FF_CRT_WORKER=0 KWIN_FF_TRIO=1 KWIN_FF_MOZ=1 KWIN_FF_EXE=1 build/kamenos.elf build/rootfs.img
	sh compat/package-probe.sh build/kamenos-win64-exe.iso compat/firefox/kwin-ff-exe.conf
