# Using KamenOS on a persistent USB drive

Use **`kamenos-usb.img`** for persistence. `kamenos.iso` and older single-partition sticks run in RAM. Simply copying the new kernel to an old stick does not create a data partition.

## First hardware boot

1. Back up the target stick. Write the `.img` to the **whole USB device** with a raw image writer (e.g. GNOME Disks → Restore Disk Image). This replaces its previous partitions and files. Do not copy the `.img` into a folder or use ISO extraction mode.
2. Connect the stick directly, preferably to an xHCI port, and boot the normal KamenOS entry via BIOS or UEFI. Leave the drive connected until the machine powers off.
3. Look for **Saving files and settings to the boot USB**. File Manager shows `USB` or `RAM only` next to free space. **System → Administration → Disks** opens System Monitor's Resources page with the current storage status.
4. Open Terminal with Ctrl+Alt+T. Run `df -h` (look for `kamenos-usb` at `/`), `echo hello > Documents/check.txt`, then `sync`. Expect **USB - up to date**. Shut down normally. Boot again and run `cat Documents/check.txt`. It should print `hello`.

Settings, terminal history, Desktop, Documents and the rest of `/` are on the same disk. The Text Editor reports **Saved to USB** after the device confirms the checkpoint. Other writes are batched starting about one second after a change. `sync`, shutdown and restart flush pending settings and filesystem changes. Save open editor buffers separately. A power cut can lose uncommitted work, and durability depends on the device honoring flushes.

## If the drive isn't available

- **Live session** means temporary storage. Check System Log for `usb:` and `storage:` lines. Try a direct port and remove duplicate copies of the same image before the next boot. The last boot menu entry intentionally ignores USB data.
- The driver supports USB high-speed and SuperSpeed mass storage using SCSI Bulk-Only Transport, LUN 0, 512-byte logical sectors and cache flush support, via xHCI or EHCI. UAS-only drives, native 4 KiB sectors, USB 3 hubs and internal SATA/NVMe disks aren't supported by this driver.
- If a mounted drive disconnects, fails I/O or returns a block with a bad checksum, saving stops. Reconnecting does not silently resume the old session. Keep unsaved text open while recovering it. The Terminal refuses a failed shutdown flush; the desktop offers an explicit choice.
- Other systems may report an unknown second partition. **Do not format it.** Back up the whole stick while KamenOS is off. Reflashing a fresh image replaces saved data.

## Building and layout

`make usb` creates a new 512 MiB image. The builder refuses to replace an existing file. For a different size use e.g. `make usb USB_IMAGE=kamenos-large.img USB_MIB=2048`. Use an even size from 192 to 2170 MiB. The image doesn't grow to fill a larger stick. The 512 MiB default provides 191 MiB for the root volume, about 179 MiB free initially.

- The first MiB contains the MBR and BIOS stages. A 127 MiB FAT32 partition holds Limine, the kernel, a 20 MiB live fallback and a per-image `store.id` module.
- The second partition (type `0xda`) begins at 128 MiB. KamenOS checks the partition layout, device capacity and image ID during boot. Exactly one matching USB disk is required. The kernel never creates or reformats a physical partition. Only the paired data partition receives filesystem writes.
- Two 1 MiB metadata areas and two data banks back a single FalsFS volume. Each modified block goes to its inactive location. Checksummed map pages are written next, followed by a device flush, an alternate checkpoint header and another flush. Mount selects the newest valid header and map; blocks are verified when read. This is recovery for interrupted commits, not a backup of earlier versions.

## Verification

`make test` includes a RAM-backed interruption test using the real image layout. It interrupts 90 write/flush boundaries of a file replacement larger than the filesystem cache, remounts, and checks that the file is a complete version. It also checks wrong IDs, partition geometry and damaged headers.

For a disposable QEMU trial build `make usb USB_IMAGE=build/trial.img` and run the following twice, fully shutting down the guest between runs. The second run should see files from the first. Use `-device usb-ehci,id=x` in place of `qemu-xhci` to exercise USB 2.

```sh
qemu-system-x86_64 -M q35 -m 512 -nic none -device qemu-xhci,id=x \
  -drive if=none,id=stick,format=raw,file=build/trial.img \
  -device usb-storage,bus=x.0,drive=stick,bootindex=1
```

QEMU checks on 12 Dec 2026: BIOS and UEFI, xHCI and EHCI, USB-only input, a 90,000-line file with matching host SHA-256 after cold boot, terminal font size and history, editor save followed by reset, read-only media, duplicate IDs, a second unrelated disk and hot removal. The other disk's image hash stayed unchanged. Physical USB persistence still needs a hardware trial.
