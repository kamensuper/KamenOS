#!/bin/sh
# Calibrate on the mandatory 0x401000 CPL3 probes, then observe signed PE entry windows.
exec qemu-system-x86_64 -d in_asm,cpu,nochain -D entry.log -dfilter '0x401000..0x401003,0x14003aeb0..0x14003aef0,0x180053640..0x180053680' "$@"

