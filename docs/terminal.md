# The Terminal

## Update, 2026-12-12

The desktop now schedules active terminals round-robin. Generation, sorting, checksums, Base64, factorization, command boundaries and scrollback output have cooperative checkpoints with a 4 ms target per slice. Ctrl+C cancels at a checkpoint with status 130; closing a running terminal requests cancellation before its stack is released. The current cancelled command skips buffered redirects. Completed earlier commands and writes are not undone. This is cooperative scheduling, so synchronous filesystem calls and commands without checkpoints can still delay repainting.

Settings and history persist on the [USB image](storage.md). `sync` flushes pending changes and prints the storage mode. The older notes below describe the original live build.

## What was checked on 2026-12-08

Files: `kernel/term.c` (window, keys, mouse, menu, the commands that need the desktop or hardware), `kernel/tty.c` and
`kernel/tty.h` (printed text and the line being typed; no drawing, so they build on a host), `tools/ttytest.c`.
`kernel/sh.c` gained `put_wrapped`: `help` now breaks lines between words at the window's width. `tools/qmon.py`
gained `type:<text>`.

## Seen in QEMU (BIOS, q35, 512 MiB, 1280x800; screenshots `build/term1.png` to `term23.png`)

- Ctrl+Alt+T opens the window with a coloured prompt; the title follows the folder.
- `uname -a`, `ls` (coloured), `echo "hi there" > t.txt && cat t.txt | tr a-z A-Z`, `ls -l /usr/share | head -5`,
  `free`, `ps`, `date`, `uptime`, `lspci | head -3`, `dmesg | tail -4`, an unknown command (red error), `cd Doc` + Tab
  (completed to `Documents/`), `pwd`.
- After a fresh boot (`term24.png`): `false || echo rescued` printed `rescued`; `true || echo skipped` and
  `false && echo skipped` printed nothing; `echo a > f.txt; echo b >> f.txt; wc -l < f.txt` printed 2;
  `cat f.txt | sort -r | head -1` printed `b`. That boot came up in the Dark colours again: the Light choice from the
  earlier boot was lost with the RAM root, as listed under Known limits.
- `help`: wrapped between words with a hanging indent at 13 px text. Page Up and Page Down scroll it.
- Up recalls earlier lines, also in a new Terminal window opened after `exit`.
- Double-click selects a word; dragging selects across three lines; Copy from the right-click menu and Ctrl+Shift+C
  copy; Ctrl+Shift+V pastes into the line, line breaks as spaces. Paste is greyed while the clipboard is empty.
- Colours submenu: Light chosen, the window redrew and a later window opened Light too. Ctrl+= twice enlarged the
  text, Ctrl+0 put it back.
- `seq 1 6000` prints to 6000 and stays responsive. Ctrl+C drops a half-typed line. Ctrl+A, Ctrl+K, Ctrl+U edit it.
- `clear`; `edit n.txt` opens the Text Editor on the file; `open /usr/share` opens the File Manager and
  `open nothere` reports the missing name; `exit` closes the window; `poweroff` logs
  "power: shutdown requested from a terminal" and QEMU exits.

## Not checked

- The mouse wheel, Shift+click, dragging past the window edge, Ctrl+L, Ctrl+D, Ctrl+W, Ctrl+Left/Right, Select All,
  the Clear menu item, Tab with several matches (the column listing), `reboot`, `open` on a file.
- The "Green on black" and "Follow the theme" colours.
- UEFI boot of this build, and real hardware.
- Non-ASCII typing in the window (the buffer's UTF-8 handling is covered by `ttytest` only).

## Known limits

- Text already printed keeps the line breaks it was printed with: `help` output wrapped for one width is cut
  mid-word after the text is enlarged or the window narrowed (seen in `term14.png`).
- A command line runs to its end before the window is drawn again; nothing can interrupt a long command.
- The Terminal settings are saved with the rest of the configuration, which the RAM root loses at power-off.

## Host tests after the last kernel change (19:00), exit code taken from each test

`ttytest` 48 checks, 0 failed. `shtest` 356 checks, 0 failed (13 new ones for the wrapped help). `usbtest` 87 checks,
0 failed. `apptest` PASS (1089409295 checks). `cfgtest`, `vfstest` and `fstest` rebuilt into /tmp with the guessed lines
recorded in `measurements.md` and `usb.md`: all PASS, `fstest` with `ASAN_OPTIONS=detect_leaks=0`.

Two bugs were found by these tests while writing the code: a UTF-8 character cut short by an ordinary byte vanished
instead of showing `?` (fixed in `tty.c`), and the first version of the help check compared against text that the
wrapping legitimately breaks (the check was corrected, and the `help` heading now wraps too).

## 21 more commands (2026-12-08, evening)

Added to `kernel/sh.c`: `base64 cal cksum cmp comm diff expand expr factor file fold hostname md5sum nl paste printenv
printf sha256sum strings tac whoami`. The table now holds 68 commands.

- Host test: `shtest` 511 checks, 0 failed (ASan/UBSan). 54 of the new expectations are the output of the GNU tools on
  the build machine for the same input; the rest (`cal`, `file`, error cases) were written by hand. The first run
  failed 5 checks: `nl` did not indent empty lines and `cmp` said "byte" where GNU says "char" (both changed to match);
  the other three were mistakes in the test itself (a C string escape, and a wrong line count for `cal 2026`).
- Seen in QEMU, BIOS (`build/cmd1.png` to `cmd3.png`): `diff`, `cmp`, `sha256sum`, `md5sum`, `cksum`, `expr`, `factor`,
  `whoami`, `hostname`, `tac`, `nl`, `base64`, `file`, `cal`, `printf`, `paste`, `help diff`. The checksums of
  `seq 1000` match Python's hashlib and GNU cksum.
- Not run in QEMU, host test only: `comm`, `expand`, `fold`, `strings`, `printenv`, `base64 -d`.
- Differences from the usual tools: `diff` prints the classic format only (no `-u`) and refuses files that differ in
  very many lines; `expr` does arithmetic and comparisons but no string matching; `printf` has no `%f`; `file` knows
  text, data, empty, folder, script, BMP, PNG and ELF. The other host tests were not rerun: only `sh.c` changed.
