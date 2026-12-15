#!/bin/sh
# Shared headless desktop launcher. BIOS and UEFI share one VM per build directory.
set -eu
cd "$(dirname "$0")/.."
fw=$1; shift
pidfile="$PWD/build/qemu-desk.pid"
monitor=${KAMENOS_MONITOR:-/tmp/fq.sock}
command -v qemu-system-x86_64 >/dev/null || { echo 'qemu-system-x86_64 is required' >&2; exit 1; }
test -r kamenos.iso || { echo 'Run make first to build kamenos.iso' >&2; exit 1; }
mkdir -p build
if [ "$fw" = uefi ]; then
  code=${OVMF_CODE:-/usr/share/OVMF/OVMF_CODE_4M.fd}
  vars=${OVMF_VARS:-/usr/share/OVMF/OVMF_VARS_4M.fd}
  if [ ! -r "$code" ] && [ -z "${OVMF_CODE:-}" ]; then
    code=/usr/share/qemu/ovmf-x86_64-4m-code.bin
    vars=${OVMF_VARS:-/usr/share/qemu/ovmf-x86_64-4m-vars.bin}
  fi
  if [ ! -r "$code" ] || [ ! -r "$vars" ]; then
    echo 'Set OVMF_CODE and OVMF_VARS to a matching firmware pair' >&2; exit 1
  fi
fi

# A stale PID may now belong to a different process. Match the absolute pidfile argument too.
if [ -s "$pidfile" ]; then
  read -r pid < "$pidfile"
  case "$pid" in ''|*[!0-9]*|0|1) exit 1;; esac
  if grep -Fzxq -- "$pidfile" "/proc/$pid/cmdline" 2>/dev/null; then
    kill "$pid"
    for i in 1 2 3 4 5 6 7 8 9 10; do
      [ -e "$pidfile" ] || break
      sleep 0.1
    done
    if [ -e "$pidfile" ]; then echo 'Previous KamenOS VM is still stopping' >&2; exit 1; fi
  fi
fi
if [ -e "$monitor" ]; then echo "Monitor in use: $monitor (set KAMENOS_MONITOR to choose another)" >&2; exit 1; fi
if [ "$fw" = uefi ]; then
  cp "$vars" build/ovmf-vars.fd
  set -- -drive "if=pflash,format=raw,readonly=on,file=$code" -drive if=pflash,format=raw,file=build/ovmf-vars.fd "$@"
fi
case " $* " in
  *' -nic '*|*' -netdev '*|*' -net '*) ;;
  *) set -- -netdev user,id=lan -device e1000,netdev=lan,romfile= "$@" ;;
esac
case " $* " in *' -cpu '*) ;; *) set -- -cpu max "$@" ;; esac
qemu-system-x86_64 -daemonize -pidfile "$pidfile" -M q35 -m 512 -cdrom kamenos.iso -boot d -display none -vga std \
  -serial file:build/serial-desk.log -monitor "unix:$monitor,server,nowait" -no-reboot "$@" > build/qemu-desk.out 2>&1 || {
  echo 'QEMU failed to start; see build/qemu-desk.out' >&2; exit 1
}
