# Read-only file views and Find in Files

This is a small Win64 file-mapping implementation, not a general EXE loader
or a Firefox launch. Its client is a normal CRT-free MinGW x64 PE in
`compat/finder-test`, using imports from KERNEL32, USER32 and GDI32. There
are no private Finder opcodes or hard-coded document bytes in the PE.

## Try it

In the Finder boot entry, type `sk`. The two bundled documents have three
matching lines. Advance twice with **Next** or Enter to see the third line
in notes.txt. **Previous** or Shift+Enter moves back. Type `y` to narrow
the query to `sky`. Escape clears the text. F5 unmaps both views and
reopens them from the same **immutable per-process snapshot**. Alt+F4
closes the window and returns to the Kamen desktop.

The toolbar also supports Tab/Shift+Tab, F3/Shift+F3, Ctrl+A, Ctrl+F,
Home, End, Left, Right, Backspace and Delete. With an empty query the
arrows and buttons browse nonempty lines. A click on a matching line
selects it; the mouse wheel steps between matches. A search selects the
first matching line, or keeps the previous document visible if none match.

The native Kamen titlebar surrounds one compact toolbar, the numbered
document and one status line. The PE draws its own client with Win32 GDI
using system colours and Kamen fonts; there are no system EDIT or BUTTON
child controls yet. This is a fixed 744 x 496 client for two short ASCII
documents, not a full text editor. It accepts 36 printable ASCII query
characters, compares case-insensitively, counts one match per nonempty
line (up to 512), and highlights the first occurrence on that line.
The app renders 20 lines at a time; it can shorten long lines for display.

## What is actually mapped

* The existing Reader service supplies the two documents at
  `C:\KamenOS\Docs\guide.txt` and `C:\KamenOS\Docs\notes.txt` from the RAM
  boot volume's FalsFS files in `/usr/share/kwin`. No new paths, host
  filesystem access, arbitrary mounted drives, write operations or guest
  path translation have been added. Files are bounded at 16 KiB apiece.
* CreateFileMappingW/A requires an open file handle, PAGE_READONLY, NULL
  security attributes and NULL name. Zero size means the whole nonempty
  file. A smaller section is allowed, but extension is not. No anonymous
  pagefile data, named sections, sharing between processes, handle
  inheritance, write-copy, writable or executable views.
* MapViewOfFile requires FILE_MAP_READ. Zero count means the whole section;
  a positive count may select a prefix. Because these files are smaller
  than the allocation granularity, only offset zero is both 64 KiB aligned
  and in range. There are eight section slots and eight separate view
  slots per process. Handles occupy the 0x5b000000 family and do not alias
  ordinary file handles. Closing the file does not destroy its section;
  closing the section does not destroy the live view.
* Before VM seal, the caller reserves 0x63000000 through 0x6307ffff as
  initially absent pages. Each view starts on a 64 KiB boundary. A
  single-CPU interrupt-masked syscall fills private RW/NX pages, with the
  last page zero-padded, then makes them R/NX **before** guest execution
  resumes. A failed integrity check aborts the guest. The design copies an
  immutable file snapshot; there is no demand paging or file coherence
  with external writers.
* VirtualQuery reports a committed PAGE_READONLY MEM_MAPPED view with
  the correct allocation base and page extent. VirtualProtect cannot
  change this mapping. UnmapViewOfFile requires the exact base of a live
  view, scrubs it, and makes its pages absent. Queries then report
  MEM_FREE. Exit cleanup drops remaining views before the file service and
  VM are torn down. Keep this release order if integrating another client.
* The app compares each mapped file against ReadFile byte-for-byte, clears
  that temporary copy and uses the mapped bytes for both display and
  search, after closing the file and section. It verifies denial of write
  access, checks VirtualQuery at map and unmap, and recomputes a hash
  before dropping each view. Serial output contains counts and hashes,
  not the typed query.

## Rebuild and check

Run at repository root:

```sh
make -C compat/mapping check
make -C compat/mapping sanitize
make -C compat/finder-test verify
make kwin-finder-iso
```

The first two targets link the production KamenOS FalsFS, VFS, file
bridge, mapping service and page walker to a host harness. They exercise
actual byte contents, read-only and NX checks, partial views, zeroed tails,
handle/view lifetime, malformed arguments, per-view removal, process
cleanup and two concurrent VMs with different bytes at the same address.
The host harness substitutes a RAM disk, heap and platform MMU operations.
The third target needs the x86_64-w64-mingw32 toolchain; it compares the
rebuilt PE byte for byte, validates its imports and checks the embedded
header. The ISO target uses the reviewed bundled PE.

With the original documents, one F5 reload and clean close, the GUI log
should include the following counters (the four denials are deliberate
FILE_MAP_WRITE requests):

```text
KWIN-GUI: files open=4 closed=4 reads=4 seeks=0 bytes=2534 denied=0
KWIN-GUI: maps create=4 closed=4 mapped=4 unmapped=4 queries=8 bytes=2534 denied=4
```

The scripted acceptance exercise includes a nonempty search, one
single-line match, a clear and a reload before closing. That path returns
exit code 42. A simple manual open and close returns 0.
