CC      := gcc
LD      := ld
CFLAGS  := -std=gnu11 -O2 -ffreestanding -fno-stack-protector -fno-stack-check -fno-pic -fno-pie \
           -m64 -march=x86-64 -mno-80387 -mno-mmx -mno-sse -mno-sse2 -mno-red-zone -mcmodel=kernel \
           -fno-strict-aliasing -fno-tree-loop-distribute-patterns -fno-asynchronous-unwind-tables \
           -Wall -Wextra -Wno-unused-parameter -Wno-sign-compare -Wno-missing-field-initializers \
           -Ikernel -Ilimine -DLIMINE_API_REVISION=2
CFLAGS += -Iports -Ivendor/lwip/src/include -Ivendor/bearssl/inc -Ivendor/tinygl/include -Ivendor/stb -Ibuild -ffunction-sections -fdata-sections
LDFLAGS := -nostdlib -static --gc-sections -z max-page-size=0x1000 -T linker.ld
SRC_C   := $(wildcard kernel/*.c)
SRC_S   := $(wildcard kernel/*.S)
OBJ     := $(patsubst kernel/%.c,build/%.o,$(SRC_C)) $(patsubst kernel/%.S,build/%.S.o,$(SRC_S))
LW := vendor/lwip/src
TLS := vendor/bearssl
GL := vendor/tinygl/src
LIBSRC := $(wildcard $(LW)/core/*.c $(LW)/core/ipv4/*.c $(TLS)/src/*/*.c) $(LW)/netif/ethernet.c
GLSRC := $(filter-out $(GL)/msghandling.c,$(wildcard $(GL)/*.c))
LIBOBJ := $(patsubst %.c,build/%.o,$(LIBSRC) $(GLSRC))
FPFLAGS := -m80387 -msse -msse2 -mfpmath=sse -fno-math-errno
ROOTFS  := $(shell find rootfs -type f 2>/dev/null)
HOSTFLAGS := -std=gnu11 -O2 -Ikernel
TESTS := $(addprefix build/,vfstest shtest fstest cfgtest ttytest usbtest apptest)

all: kamenos.iso
deps:
	python3 tools/vendor.py
USB_IMAGE ?= kamenos-usb.img
USB_MIB ?= 512
usb: build/kamenos.elf build/rootfs.img
	tools/mkstick.sh "$(USB_IMAGE)" "$(USB_MIB)"
$(shell mkdir -p build)

build/fonts.bin: tools/mkfont.py
	python3 tools/mkfont.py $@
build/icons.bin: tools/mkicons.py
	python3 tools/mkicons.py $@
build/isr.S.o: build/fonts.bin build/icons.bin
build/%.o: kernel/%.c kernel/*.h
	$(CC) $(CFLAGS) -c $< -o $@
build/%.S.o: kernel/%.S
	$(CC) $(CFLAGS) -c $< -o $@
build/vendor/bearssl/%.o: CFLAGS += -I$(TLS)/src -DBR_USE_URANDOM=0 -DBR_USE_UNIX_TIME=0 -DBR_RDRAND=0 -DBR_AES_X86NI=0 -DBR_SSE2=0 -DBR_ENABLE_INTRINSICS=0 -DBR_GHASH_PCLMUL=0
build/vendor/tinygl/%.o: CFLAGS += $(FPFLAGS) -DNDEBUG -fwrapv
build/render.o build/webimage.o: CFLAGS += $(FPFLAGS)
build/render.o: CFLAGS += -Wno-unused-function
build/vendor/%.o: vendor/%.c ports/lwipopts.h ports/arch/cc.h
	@mkdir -p $(@D)
	$(CC) $(CFLAGS) -w -c $< -o $@
build/anchors.h: vendor/certifi/certifi/cacert.pem $(TLS)/tools/ta.c
	$(MAKE) -s -C $(TLS) BUILD=../../build/host-ssl ../../build/host-ssl/brssl
	build/host-ssl/brssl ta -q $< > $@.tmp
	mv $@.tmp $@
build/net.o: build/anchors.h ports/lwipopts.h ports/arch/cc.h
build/kamenos.elf: $(OBJ) $(LIBOBJ) linker.ld
	$(LD) $(LDFLAGS) $(OBJ) $(LIBOBJ) -o $@
build/mkfs: tools/mkfs.c kernel/falsfs.c kernel/falsfs.h
	$(CC) $(HOSTFLAGS) -DFFS_HOST tools/mkfs.c kernel/falsfs.c -o $@
build/rootfs.img: build/mkfs $(ROOTFS) tools/mkwall.py
	python3 tools/mkwall.py rootfs/usr/share/backgrounds
	build/mkfs $@ 96 rootfs
kamenos.iso: build/kamenos.elf build/rootfs.img limine.conf
	rm -rf build/iso && mkdir -p build/iso/boot/limine build/iso/EFI/BOOT
	cp build/kamenos.elf build/rootfs.img build/iso/boot/
	cp limine.conf limine/limine-bios.sys limine/limine-bios-cd.bin limine/limine-uefi-cd.bin build/iso/boot/limine/
	cp limine/BOOTX64.EFI limine/BOOTIA32.EFI build/iso/EFI/BOOT/
	xorriso -as mkisofs -R -r -J -b boot/limine/limine-bios-cd.bin -no-emul-boot -boot-load-size 4 \
	  -boot-info-table -hfsplus -apm-block-size 2048 --efi-boot boot/limine/limine-uefi-cd.bin \
	  -efi-boot-part --efi-boot-image --protective-msdos-label build/iso -o $@
	./limine/limine bios-install $@

build/vfstest build/shtest build/cfgtest: kernel/vfs.c kernel/falsfs.c
build/shtest: kernel/sh.c
build/cfgtest: kernel/config.c
build/fstest: kernel/falsfs.c
build/fstest: HOSTFLAGS += -DFFS_HOST
build/ttytest: kernel/tty.c
build/apptest: kernel/calc.c kernel/mines.c
build/apptest: LDLIBS += -lm
$(TESTS): build/%: tools/%.c kernel/*.h
	$(CC) $(HOSTFLAGS) $(filter %.c,$^) -o $@ $(LDLIBS)
build/storetest: tools/storetest.c kernel/store.c kernel/falsfs.c kernel/store.h kernel/falsfs.h
	$(CC) $(HOSTFLAGS) -DFFS_HOST $(filter %.c,$^) -o $@
test: $(TESTS) build/storetest build/mkfs
	@set -e; for t in $(TESTS); do $$t; done
	python3 -B tools/storetest.py
clean:
	rm -rf build/*.o build/vendor build/host-ssl build/anchors.h build/kamenos.elf build/iso kamenos.iso $(TESTS) build/storetest
.PHONY: all clean test usb deps
