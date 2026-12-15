#!/bin/sh
# Boot kamenos.iso headless under UEFI (OVMF); monitor on /tmp/fq.sock, serial log in build/serial-desk.log
exec sh "$(dirname "$0")/run-desk.sh" uefi "$@"
