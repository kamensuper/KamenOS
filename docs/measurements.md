# KamenOS idle measurements

Everything here is QEMU host CPU time, read by `tools/pwmeas.py` over 20 s samples. It is not a power measurement and
says nothing certain about a real laptop. QEMU ran without hardware virtualisation (`info kvm`: disabled), machine q35,
512 MB, OVMF, 1280x800.

## 8 Dec 2026: what a blinking caret in the Text Editor costs

Same steps for every variant: boot, pointer home, 20 s sample of the bare desktop, click the Text Editor launcher,
type "hi xxxxx", then 20 s samples with the editor focused.

| Variant | Bare desktop | Editor focused, caret blinking |
|---|---|---|
| Before the change (sha256 4f7b115e...) | 0.5% | 1.5%, 1.7%, 1.6% |
| Tick repaint limited to changed pixels, rows compared with the byte-wise `memcmp` | 0.4% | 2.8%, 2.9% (worse) |
| Same, rows compared 8 bytes at a time (sha256 43259936...) | 0.4% | 1.5%, 1.5%, 1.4%; after minimize and restore 1.3%, 1.3%, 1.3% |
| Measurement only: the editor's frame runs on each tick, nothing is sent to the screen | 0.5% | 1.0%, 1.0%, 1.0% |

Other readings on the 43259936 build, same boot:

- Editor minimized: 0.4%, 0.4%, 0.5%.
- Editor visible behind a focused File Manager (no tick in either window): 0.4%, 0.5%, 0.4%.
- Clicking the bare desktop does not take the focus from the editor; the caret went on blinking (1.3%, 1.4%).

Interrupt rate: 18.0 to 18.1 timer interrupts per second in every sample where it was printed (old build with the
editor focused, new build bare desktop and editor focused). The later samples only kept the CPU line.

What this says:

- A blinking caret costs about 1 point over the 0.4 to 0.5% floor.
- About half of that is the editor redrawing its whole window twice a second (frame-only variant: 1.0%).
- Keeping a copy of the window and comparing it costs nearly as much as compositing the whole window did. The
  changed-pixels repaint moved the reading from about 1.6% to about 1.4%, which is close to the spread between boots.
- The caret was confirmed to keep blinking on the changed build: six screenshots 0.3 s apart differed only in the
  box (150,118)-(151,137).

## 8 Dec 2026: the caret blinked by the window manager

Change: the editor no longer draws its caret or asks for a tick twice a second. It declares the caret's rectangle
(`ui_caret`), and the window manager paints or hides those pixels on the blink deadline (`caret_lit`,
`caret_next_ms` in `kernel/idle.h`). No frame runs for a blink. The caret build's sha256 starts
87511537a2b802c5. Same steps as above, one boot for everything below.

| State | QEMU host CPU | Timer interrupts per second |
|---|---|---|
| Bare desktop | 0.4% | 18.1 |
| Editor focused, caret blinking | 0.5%, 0.5%, 0.5% | 19.9, 20.0, 20.0 |
| File Manager focused in front of the editor | 0.4% | 18.1 |
| File Manager dragged aside, editor visible and unfocused | 0.5% | 18.1 |
| Editor clicked, focus back | 0.5% | 20.0 |
| Editor minimized | 0.4% | 18.1 |
| Editor restored from the task list | 0.5% | 20.0 |
| Find bar open, keyboard focus in the Find field | 0.5% | 18.0 |
| Caret scrolled out of view (41 lines, view at the top) | 0.4% | 18.1 |
| Text size 16, window moved, caret blinking | 0.4% | 20.0 |
| Second workspace shown, editor on the first | 0.5% | 18.1 |

The blinking caret now reads 0.5% against 1.5 to 1.7% before the change and a floor of 0.4 to 0.5%. It adds two
timer interrupts per second (18.1 to 20.0) and nothing measurable in CPU time at this resolution.

Behaviour checked with six screenshots 0.3 s apart unless noted:

- Editor focused: consecutive shots differ only in (150,118)-(151,137), or not at all.
- After each of six key presses, at varied delays, the caret was lit in the shot taken straight after: one
  full-height column at x = 158, 166, 174, 182, 190, 198.
- File Manager focused: no shot differs; with the File Manager dragged aside the editor shows no caret column.
- Focus back, restore from minimized, return from the second workspace: the blink resumes at the caret.
- A context menu covering the lower part of the caret: only (198,118)-(199,122) blinks; the menu is not painted over.
- Find field focused: nothing blinks and the text shows no caret.
- Caret scrolled out of view: no shot differs. (A first attempt turned the wheel the wrong way, the view did not
  move, and the caret correctly went on blinking at (86,559)-(87,578): 0.4%, 20.0 per second.)
- After a drag selection the caret blinks at its new place (174,118)-(175,137); after moving the window by
  +100,+60 it blinks at (274,178)-(275,197); at text size 16 it is 2 pixels wide, (304,178)-(306,199).
- Nothing was logged on the serial line after "desktop: started".

Host test: `apptest` passes 1,089,409,295 checks, plain and under AddressSanitizer and UBSan, including the new
`test_caret`.

Not checked: the single-line text fields of the widget toolkit (Find, file dialogs, the File Manager location bar)
still draw a steady caret themselves; they were not changed.

## 8 Dec 2026: what the changed-pixel repaint buys a window that ticks

With the caret gone from the tick path, the windows that still tick are Settings and the System Log (500 ms), About
and the System Monitor (1 s), Mines while a game runs (250 ms), the panel calendar (200 ms) and the editor during a
drag (60 ms). Settings was used as the sample: opened from the launcher on the Appearance page, where nothing changes
between ticks, pointer parked at (1240,740). One boot per build.

| Build | Bare desktop | Settings open |
|---|---|---|
| Current source, tick repaint limited to changed pixels (sha256 87511537a2b802c5...) | 0.5% | 1.4%, 1.5%, 1.5% |
| Measurement only: every tick sends the whole window to the screen (sha256 bb9c170c029e7a87..., built from a copy in /tmp/nodiff) | 0.3% | 1.6%, 1.7%, 1.9% |

Timer interrupts: 18.0 to 18.1 per second in every sample.

What this says: the changed-pixel repaint is worth roughly 0.2 to 0.4 of a point to a window that ticks without
changing, on one boot each, and the two boots' bare-desktop readings differ by 0.2 themselves. The larger part, about
a point over the floor, is the frame running at all. A window that has nothing due should not tick.

## 8 Dec 2026: Settings no longer ticks when it has nothing due

Settings used to tick every 500 ms for as long as it was open. It now asks for frames only while a change is waiting
to be saved (300 ms) or while its Date and Time page is on screen (1 s). The tick used to be how Settings noticed a
setting changed elsewhere, so the three places that do that now call `set_refresh()`: the Image Viewer's "set as
background", the panel clock menu, and the editor's text size and line-number toggles.

Same method as the section above: Settings opened from the launcher on Appearance, pointer parked at (1240,740), 20 s
samples, one boot per build. Three builds were measured because two gaps were closed on the way.

| Build | Bare desktop | Settings open, Appearance | Date and Time page | Same page, minimized |
|---|---|---|---|---|
| Before (sha256 87511537a2b802c5..., from the section above) | 0.5% | 1.4%, 1.5%, 1.5% | not measured | not measured |
| First cut (sha256 0d3e80a2919e7b76...) | 0.5% | 0.4%, 0.4%, 0.4% | 1.1% | not measured |
| Minimized window still saves (sha256 097f838e2257dc62...) | 0.4% | 0.4%, 0.4%, 0.4% | not measured | not measured |
| Final, clock stops while minimized (sha256 a8b2c6c77cfdb988...) | 0.4% | 0.5%, 0.4%, 0.5% | 0.9% | 0.5% |

Timer interrupts: 18.1 per second on the bare desktop and with Settings idle, 18.4 on the Date and Time page, 20.0
with the Text Editor focused.

What this says: an idle Settings window now reads the same as the bare desktop, within the 0.1 the samples move by
themselves. The Date and Time page costs about half a point while it is on screen and nothing once minimized.

Checked on the final build, by screenshot and by reading the guest's RAM disk out of a memory dump (`pmemsave`, then
looking for the settings file (now `/etc/kamenos.conf`) at block boundaries inside the disk):

- The clock on the Date and Time page runs again after the window is restored from minimized: three screenshots about
  two seconds apart differ only in the seconds digits. With the page on screen before minimizing, the final build was
  sampled for CPU only (0.9%, 18.4 interrupts per second); the screenshot series of the running clock, six shots that
  each differ from the one before, is from the first build.
- Settings minimized on its Date and Time page, Ctrl+= in the Text Editor: no saved settings file before the key, one
  after it, containing `ed_size=14`. CPU afterwards 0.4% at 20.0 interrupts per second with the editor focused, the
  same rate the caret section above records for a focused editor alone (19.9 to 20.0). A Settings tick still running
  would be expected to add to that rate, by about 3.3 a second at 300 ms or 1 at 1 s; that expectation is arithmetic,
  the ticks themselves were not counted.
- On the second build, a checkbox changed inside Settings ("Show the date") was saved as well: a second copy of the
  file with `clock_date=0`.

Not checked: the "could not be saved" footer (no save was made to fail), and the Image Viewer and panel clock paths
with Settings open, which were changed by reading the code only.

Found on the way, not changed: the Text Editor never saves its own text size or line-number setting. Settings saves
them when it happens to be open. Nothing survives a reboot today (the root is a RAM disk), so this shows only once
there is a persistent volume: a size chosen with Settings closed would then be gone at the next boot. This was already
so before today.

Host tests after the change: `apptest` rebuilt with the line in its header, PASS (1089409295 checks). `cfgtest` and
`vfstest` include `desk.h`, which changed; rebuilt into /tmp with
`gcc -O1 -g -Wall -Wextra -fsanitize=address,undefined -Ikernel tools/<test>.c [kernel/config.c] kernel/vfs.c kernel/falsfs.c`
(a guess, the real line is not recorded anywhere), both PASS. `fstest` was not rebuilt (nothing it compiles changed);
the existing binary prints nothing and exits 1 under LeakSanitizer, because the test never frees its disk and FalsFS
has no unmount, and passes its 4000 random operations with `ASAN_OPTIONS=detect_leaks=0`.
