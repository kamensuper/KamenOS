#!/bin/sh
# Boot kamenos.iso headless with USB input only: run-usb.sh <bios|uefi> <qemu arguments for the USB controller and devices>
# The PS/2 controller is switched off, so whatever input reaches the desktop came through USB.
# Monitor on /tmp/fq-usb.sock, serial log in build/serial-usb.log. Only the emulator this script started before is stopped.
cd "$(dirname "$0")/.." || exit 1
fw="$1"; shift
if [ -f build/qemu-usb.pid ]; then
  pid="$(cat build/qemu-usb.pid)"
  if [ -n "$pid" ] && grep -q 'fq-usb.sock' "/proc/$pid/cmdline" 2>/dev/null; then kill "$pid"; sleep 0.5; fi
fi
rm -f /tmp/fq-usb.sock build/serial-usb.log build/qemu-usb.pid
set -- -M q35,i8042=off -m 512 -cdrom kamenos.iso -boot d -display none -vga std \
  -serial file:build/serial-usb.log -monitor unix:/tmp/fq-usb.sock,server,nowait -no-reboot -pidfile build/qemu-usb.pid "$@"
if [ "$fw" = uefi ]; then
  cp /usr/share/OVMF/OVMF_VARS_4M.fd build/ovmf-vars-usb.fd
  set -- -drive if=pflash,format=raw,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.fd -drive if=pflash,format=raw,file=build/ovmf-vars-usb.fd "$@"
fi
setsid nohup qemu-system-x86_64 "$@" > build/qemu-usb.out 2>&1 < /dev/null &
