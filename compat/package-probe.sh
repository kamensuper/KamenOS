#!/bin/sh
# Package the opt-in lab ISO separately from the ordinary distribution.
set -eu
out=$1
config=${2:-compat/kwin-probe.conf}
tmp=$(mktemp -d build/kwin-iso.XXXXXXXX)
trap 'rm -rf "$tmp"' EXIT HUP INT TERM
mkdir -p "$tmp/boot/limine" "$tmp/EFI/BOOT"
cp build/kamenos.elf build/rootfs.img "$tmp/boot/"
cp "$config" "$tmp/boot/limine/limine.conf"
cp limine/limine-bios.sys limine/limine-bios-cd.bin limine/limine-uefi-cd.bin "$tmp/boot/limine/"
cp limine/BOOTX64.EFI limine/BOOTIA32.EFI "$tmp/EFI/BOOT/"
xorriso -as mkisofs -R -r -J -b boot/limine/limine-bios-cd.bin -no-emul-boot -boot-load-size 4 \
  -boot-info-table -hfsplus -apm-block-size 2048 --efi-boot boot/limine/limine-uefi-cd.bin \
  -efi-boot-part --efi-boot-image --protective-msdos-label "$tmp" -o "$tmp.pack.iso"
./limine/limine bios-install "$tmp.pack.iso"
mv -f "$tmp.pack.iso" "$out"
