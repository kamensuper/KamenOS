# Win64 Firefox: private startup environment

This adds twelve real UCRT providers used by sixteen ordinary import slots of
the five authenticated Windows Firefox 157.0 startup images. It does not run
Firefox, edit a PE, or change the launch decision. On top of Sections-Verified,
the argv and environment changes together reduce the ordinary unresolved
count by 29 (415 to 386). Remaining loader policy and runtime prerequisites
still apply. No Microsoft or Mozilla executable is part of this source patch.

    sh compat/firefox/test_crtargs.sh /path/to/verified/core
    sh compat/firefox/test_crtenv.sh /path/to/verified/core

The SHA-256-pinned checks inspect the actual images with KamenOS' PE reader,
verify the IAT is unchanged, and require every provider to be imported.
They exercise the real process/VM and trap-frame checks with guest addresses
under optimized and address/undefined-behavior sanitizer builds. The latter
also disables RDRAND to exercise the explicit failure and errno path. Build
and boot with the independent compat/firefox-acceptance instructions for the
separate QEMU pre-entry regression.

## Scope

* One zeroed kwin_crtenv per VM. Enable while mapping, before seal, after
  kwin_invoke_map. Release on every exit and partial construction. This code
  requires serialized execution; no service allocates on the trap stack.
* CRT environment is process-local and separate from the Win32 profile.
  Initialize from the authoritative startup snapshot, not guest PEB fields.
  A wmain initial vector survives updates. Current narrow/wide data is
  synchronized across _putenv additions, changes and deletions. The initial
  profile supports UTF-16 values, narrow Windows-1252 only, 128 printable
  ASCII keys of at most 127 characters, and 32,768 UTF-16 units including the
  double terminator. Refuse unrepresentable narrow requests. A guest changing
  pointer cells cannot redirect supervisor reads or publications. Unsupported
  parameter validation callbacks stop rather than resuming execution.
* The app type and file translation default are process-local. __p__commode
  returns a writable guest int. No FILE implementation is implied. Consume
  these in the stream provider, not a second set of globals.
* _time64 uses the same local clock / UTC bias as KamenOS' FILETIME APIs.
  rand_s requires the approved hardware RDRAND source and has no PRNG or
  timestamp fallback. A missing source zeroes the output and signals failure.
* Environment storage is fixed RW/NX (0x4e0b0000 through 0x4e0dbfff).
  Service IDs 0x3ed–0x3f6 and 0x250–0x251 exclusively use checked RX thunks.

References: [CRT environment](https://learn.microsoft.com/cpp/c-runtime-library/environ-wenviron),
[_putenv](https://learn.microsoft.com/cpp/c-runtime-library/reference/putenv-wputenv),
[_set_fmode](https://learn.microsoft.com/cpp/c-runtime-library/reference/set-fmode),
[rand_s](https://learn.microsoft.com/cpp/c-runtime-library/reference/rand-s),
[_time64](https://learn.microsoft.com/cpp/c-runtime-library/reference/time-time32-time64).
