# KamenOS roadmap

The [persistent USB image](docs/storage.md) is ready for hardware trials. These are proposed improvements to existing behavior, in priority order.

1. **Check persistence on the target hardware.** Record controller, USB speed, storage status and cold-boot results from two sticks. Reproduce failures in QEMU before changing driver timeouts or compatibility rules.
2. **Reduce stalls on slow flash.** Measure the longest input-to-paint delay during large saves, copies and wallpaper changes. Split the slowest disk operations into smaller steps while preserving the checkpoint ordering. Target a 95th percentile below 33 ms during background writes.
3. **Extend cooperative scheduling.** Cover the remaining long text filters and directory walks. Test Ctrl+C, window close and concurrent edits while two jobs run. Check that a cancelled redirect never replaces the original and that repeated runs return memory to baseline.

## Local checks

- `make test` runs eight host suites with GCC, GNU Make, Python 3 and a libc with `strlcpy`/`strlcat`.
- `make usb` builds a fresh persistent `kamenos-usb.img`. It requires mtools, binutils, Pillow and DejaVu fonts. Choose a new `USB_IMAGE` filename for subsequent builds.
- `make -j4` builds `kamenos.iso`. It also needs binutils, Python 3 with Pillow, DejaVu Sans, Serif and Sans Mono (regular and bold), and xorriso.
- With QEMU installed, run `tools/run-bios.sh` or `tools/run-uefi.sh`. For a custom firmware location set `OVMF_CODE` and `OVMF_VARS`. Check `build/serial-desk.log`, then run `python3 tools/qmon.py /tmp/fq.sock shot:desktop quit` to capture the screen and stop the VM.
