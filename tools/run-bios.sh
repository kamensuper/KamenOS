#!/bin/sh
# Boot kamenos.iso headless under legacy BIOS; monitor on /tmp/fq.sock, serial log in build/serial-desk.log
exec sh "$(dirname "$0")/run-desk.sh" bios "$@"
