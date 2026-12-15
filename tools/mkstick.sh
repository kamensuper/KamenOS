#!/bin/sh
# Build a new image file, never write a drive or replace an existing session.
set -e
cd "$(dirname "$0")/.."
exec python3 tools/mkstick.py "${1:-kamenos-usb.img}" "${2:-512}"
