# KamenOS USB keyboard and mouse: historical input tests

For the persistent USB image see [USB storage](storage.md). These earlier tests cover input. Legacy branding in the archived text logs has been redacted.

A USB keyboard and mouse drive the desktop under QEMU on both controller types KamenOS has a driver for, xHCI (USB 3)
and EHCI (USB 2), under legacy BIOS and UEFI, directly and through a full speed hub, including plugging in after boot.
Nothing has run on real hardware. One arrangement is known not to work and two could not be tested at all, and the
laptop may well have any of them, so the first try on the laptop should be a USB 3 socket with no hub.

Everything below was run on 8 Dec 2026 between 16:14 and 16:52 against one ISO image, 111753216 bytes, sha256
`cbcebbf68afcd82b7003b7d77d298b150eb2d3e06d071e7b5ca99187bc125315`, which `make -q` reports as up to date with the
sources. QEMU 10.0.13 (Debian), no hardware virtualisation (`info kvm`: disabled), machine q35, 512 MB, OVMF for the UEFI
runs. The serial log of every run and its last screenshot are in `docs/usb-runs/`. The exact QEMU device arguments and
key sequences of each run were not saved; the table below describes them from the run notes, not from a transcript.

## What to try on the laptop

1. Write this image to the stick the same way as the last one and boot it, with the USB keyboard and mouse plugged
   straight into USB 3 sockets (usually blue, or marked SS; that is the convention as I remember it, not something read
   off this laptop).
2. If one of them does nothing, move it to another socket and wait a second: ports are looked at every 250 ms.
3. If only USB 2 sockets are free, try them anyway, then try a USB 2 hub in between. Both are gaps: the first is known
   not to work when the socket has a companion controller, the second has never run (see below).
4. Get the log lines that start with `xhci`, `ehci` or `usb:` and photograph them. They say which controllers the
   laptop has and what each port made of its device, which is what is missing today. Three ways, all tried under QEMU:
   - with a mouse: System > Administration > System Log;
   - with a keyboard only: Alt+F2, type `log`, Enter (run 11);
   - with neither: pick "KamenOS (verbose boot log)" in the boot menu. The log stays on screen for 8 seconds before the
     desktop starts (run 12). It held QEMU's 26 lines with room to spare, but the USB lines come last and a laptop
     lists more PCI devices, so they may fall off the bottom of the box. That was not tried.

The laptop's own keyboard and touchpad, if they worked before, go through PS/2 and should still work: PS/2 alone (run 9)
and PS/2 together with USB devices (run 10) were both rerun on this image.

Port numbers in the log are the controller's, not the socket's. Under QEMU the device in QEMU's port 1 was logged as
`xhci0 port 5`.

| Line | Meaning |
|---|---|
| `xhci0: ... xHCI ..., N ports (K of them USB 3), M device slots` or `ehci0: ... EHCI ..., N ports, M companion controllers` | A supported controller was found |
| `usb: ... is a UHCI controller` / `OHCI controller, for which there is no driver: its ports stay dead` | A USB 1.1 controller is present and ignored |
| `ehci0 port P: a low speed device straight on a USB 2 port is not driven ...` (or `full speed`) | The known gap below |
| `usb: ...: a USB 3 device, which is left alone` | The input-only build did not handle SuperSpeed devices |
| `usb: ...: the device did not come out of its reset`, `a ... device was left alone: ...`, `a keyboard stopped answering` | A device was seen and then given up on; the line says at which step |
| `...: the firmware did not let go of the controller; taking it anyway` | The firmware handover timed out (never seen under QEMU) |
| `usb: K keyboards and M mice in use` | What the desktop takes input from after the first look at the ports |
| `usb: no controller in use` | Neither an xHCI nor an EHCI controller was found |

## Tested under QEMU

The USB runs used `tools/run-usb.sh`, which starts the machine with `-M q35,i8042=off`. There is no PS/2 controller, and
the log says so (`ps2: no controller in this machine; a keyboard and a pointer can only come from USB`), so whatever
reached the desktop in runs 1 to 8 and 11 came through USB. The pointer was moved from the top left corner to the Text
Editor launcher at (340,13) and clicked, and keys were sent with the monitor's `sendkey`. "Typed" is what I read off the
screenshot of the editor afterwards. Speeds are from the kernel log lines in `docs/usb-runs/`; the monitor's output was not
saved, so those lines are the only record.

| # | Firmware | Controller | Devices | Speed | Editor opened by click | Typed, as read on screen |
|---|---|---|---|---|---|---|
| 1 | BIOS | xHCI | keyboard and mouse on controller ports | high (480 Mb/s) | yes | `xh` / `D4` |
| 2 | BIOS | xHCI | same, forced with `usb_version=1` | full (12 Mb/s) | yes | `fs` / `W6` |
| 3 | BIOS | EHCI, no companion | keyboard and mouse on controller ports | high | yes | `eh` / `K1` |
| 4 | UEFI | EHCI, no companion | same | high | yes | `ue` / `P8` |
| 5 | BIOS | xHCI | keyboard and mouse behind QEMU's `usb-hub` | full, hub also full | yes | `hb` / `M2` |
| 6 | UEFI | xHCI | same | full, hub also full | yes | `uh` / `N3` |
| 7 | BIOS | xHCI | none at boot; both plugged in, keyboard pulled, another plugged into a third port | high | yes | `hp` before the pull, `R7` after the replug |
| 8 | BIOS | EHCI with a UHCI companion | full speed keyboard on port 1, high speed mouse on port 3 | full / high | yes (mouse) | nothing: the keyboard is not driven |
| 9 | BIOS | none (`tools/run-bios.sh`) | the PS/2 keyboard and mouse | - | yes | `ps2` / `Z5` |
| 10 | BIOS | xHCI, PS/2 controller also present | USB keyboard and mouse, PS/2 keyboard and mouse | high | yes | `bo` / `T9` |
| 11 | BIOS | xHCI | keyboard only | high | no mouse | Alt+F2, `log`, Enter opened the System Log |
| 12 | BIOS | xHCI, PS/2 also present, "verbose boot log" entry | keyboard and mouse behind `usb-hub` | full | not tried | not tried; the boot screen showed every USB line, desktop started at 8.7 s |

Each second line starts with a shifted letter, so Shift is covered. Only the left button was used; the wheel and the
other buttons were not exercised.

Three limits on what these rows prove. In run 10 QEMU's `info mice` marked the USB mouse as the one receiving the
movement (that output was not saved), so the click came through USB, but I did not determine which of the two
keyboards QEMU sent the keys to. In
run 7 a key sent while no keyboard was attached changed only the caret, which shows that the desktop kept running after
the removal and nothing more, since QEMU had no keyboard to deliver it to. The kernel logged QEMU's mouse as
`a mouse with a wheel` in every run, which means it was read through its own report descriptor each time: the fallback
to the boot protocol for a mouse never ran.

Run 7's log after boot:

```
[   0.131] usb: 0 keyboards and 0 mice in use; others are picked up when plugged in
[   3.281] usb: xhci0 port 5: high speed device 0627:0001
[   3.282] usb:   a keyboard
[   3.404] usb: xhci0 port 6: high speed device 0627:0001
[   3.405] usb:   a mouse with a wheel
[  14.006] usb: xhci0 port 5: device removed
[  18.162] usb: xhci0 port 7: high speed device 0627:0001
[  18.163] usb:   a keyboard
```

QEMU's ports 1, 2 and 3 appear as the kernel's 5, 6 and 7, and the controller line reads `8 ports (4 of them USB 3)`. That
ports 1 to 4 are the USB 3 halves is my inference from those two facts; the log does not print which four they are.

Run 9's log has `ps2: keyboard ready, pointer present with wheel, input by interrupt` and `usb: no controller in use`:
the USB code leaves a machine without USB controllers alone.

## Known not to work: a slower device straight on a USB 2 port that has a companion controller

Run 8 is the failure case, and it fails the way the code says it should. An EHCI controller only speaks high speed. A
full or low speed device plugged straight into one of its ports is meant to be handed to a companion controller (UHCI or
OHCI), and KamenOS has no driver for either. The log:

```
[   0.019] usb: 00:1d.0 is a UHCI controller, for which there is no driver: its ports stay dead
[   0.026] ehci0: 00:1d.7 EHCI 1.00, 6 ports, 1 companion controller
[   0.297] ehci0 port 1: a full speed device straight on a USB 2 port is not driven: that takes the port's companion controller, for which there is no driver. Try a USB 3 port, or a USB 2 hub in between
[   0.502] usb: ehci0 port 3: high speed device 0627:0001
[   0.506] usb:   a mouse with a wheel
[   0.506] usb: 0 keyboards and 1 mouse in use; others are picked up when plugged in
```

The mouse opened the editor. Five key presses on the keyboard (`c`, `o`, Enter, Shift+`q`, `2`) left the editor empty at
line 1, column 1; the only difference between the screenshots before and after is a box one pixel wide at the caret.

This matters more on real hardware than under QEMU. QEMU's keyboard and mouse can pose as high speed devices; as far as
I remember (not checked) ordinary wired keyboards and mice are low or full speed. Which controllers the laptop has, and
which sockets belong to which, is not known.

## Not tested

**A slower device behind a high speed hub, on either controller.** This is what a USB 2 hub gives, and what the log
message above recommends. QEMU has no high speed hub: `usb-hub` has no speed option and shows as 12 Mb/s, so runs 5, 6
and 12 only cover a full speed hub on xHCI. On xHCI the untested part is small, three fields in the device's slot
context that name the hub and its port (`xhci.c` lines 85 and 86). On EHCI it is the whole split transaction: the hub's
translator is addressed in the queue head, and an interrupt endpoint is started in microframe 0 and completed in 2, 3
and 4. A hub of any speed on EHCI was not run either.

The only check of the EHCI words is `tools/usbtest.c`, which compares them against values put together by hand from the
field positions. I also read `ehci_qh_info1` and `ehci_qh_info2` in `kernel/usb.h` against Linux's `ehci-q.c`,
`ehci-sched.c`, `ehci.h` and `ehci-hcd.c` (copies fetched on 8 Dec 2026 and kept outside the tree; their kernel version
was not recorded, and they are not in the source archive). They agree on the speed bits, the control endpoint flag
for a slower device, the data toggle taken from the transfer, NAK reload 4 at high speed and 0 through a translator, hub
address at bit 16 and hub port at bit 23, and completion in microframes 2, 3 and 4 after a start in microframe 0. That
last one is what Linux does when `USB_EHCI_TT_NEWSCHED` is on, and the Kconfig in Linux master, fetched from GitHub at
16:43, has it `default y`. One field I did not follow to its source in Linux: the transactions per microframe for a high
speed interrupt endpoint, which KamenOS fixes at one. Agreeing with Linux on the words is not a run. The split
transaction itself, its error handling and its timing have never executed.

**Low speed devices, anywhere.** QEMU's keyboard and mouse were full or high speed in every run.

**Super speed devices.** These are not driven at all, by design: whatever comes up on the USB 3 half of a socket is
logged as `a USB 3 device, which is left alone` (`usb.c` line 120, `xhci.c` line 208). That covers a USB 3 hub, so a
keyboard behind a USB 3 hub in a USB 3 socket is reachable only if the hub's USB 2 half also shows up. No run had a
super speed device, so the line itself has never been seen.

**Taking the controller from the firmware.** Both drivers ask the firmware to let go and carry on after a one second
wait if it does not. No saved log has the `did not let go` line, so the wait never ran out, but whether SeaBIOS or OVMF
held the controller in the first place was not looked at. Treat this as unproven against a laptop's firmware.

**Real hardware.** Nothing: no real controller, hub, keyboard or mouse.

## Limits by design

Keyboards are used through the boot protocol (modifiers and six keys at once), so a keyboard that does not offer it is
not taken. A mouse is used through its own report descriptor when that describes relative X and Y, else through the boot
protocol; tablets and touch screens report positions and are not taken. Up to 32 devices, and the first 15 ports of a
hub. A keyboard or mouse is taken behind at most four hubs in a row: a fifth hub is set up, but anything plugged into it
is refused (`usb.c` line 175). That limit was read, not run.

Neither controller's interrupt is used; the drivers' own comments say so and I found no handler. While a USB keyboard or
mouse is in use the desktop asks to be woken 8 ms later every time, about 125 times a second however idle it is, and
every 250 ms when a controller is present with nothing on it. On a machine with no PS/2 controller the kernel also falls
back to a fixed timer tick: every run with `i8042=off` logged `idle: 250 Hz timer tick`, while runs 9, 10 and 12 logged
`idle: timer armed for the next deadline (55 ms at most)`. None of this cost has been measured, and it works against the
idle figures in `measurements.md`: the scripts those were taken with start a machine with no USB controller.

## Host tests on the same sources

All five were rebuilt after the last kernel change (15:51) and run, with the exit code taken from the test itself.
`usbtest` and `apptest` were built from the lines in their headers: 87 checks, 0 failed, and PASS (1089409295 checks).
The other three have no recorded build line. `cfgtest` and `vfstest` were built with the line guessed in
`measurements.md`, and `fstest` with that line plus `-DFFS_HOST`, the switch the Makefile uses for `mkfs`; without it
`fstest` does not link. All three PASS, `fstest` over 4000 random operations with `ASAN_OPTIONS=detect_leaks=0` (the
test never frees its disk; see `measurements.md`).
