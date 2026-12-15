# Win64 FILE bridge for the verified Firefox core

After merging the identity broker, private RAM volume API, CRT environment, init,
format and locale checkpoints:

    sh compat/firefox/test_crtio.sh /path/to/verified-closure

The script verifies the five original hashes, compiles the freestanding
provider, then runs optimized and ASan/UBSan builds over private VM pages.
No original instruction is called. The provider handles 31 imported ABI names
at 9 Firefox, 19 mozglue and 22 msvcp140 ordinary IAT sites.

- Sixteen descriptor/stream pairs. Each guest FILE is a fixed record with
  independently verified extent. The three GUI standard streams are detached,
  with -2 semantics. FILE pointers, buffer fields and file IDs never become
  kernel pointers, access rights, or path authority. No host files are opened.
- The install adapter opens only resolved read-only C:\\Mozilla\\ names, checked against the
  immutable verified installation. Read-shared modes _SH_DENYNO and
  _SH_DENYWR, explicit r/b/t, simple cache hints and default _fmode.
  Exclusive install sharing, invalid-parameter-handler paths, UTF codecs and
  non-ASCII names are not silently accepted. A valid write attempt on a
  manifest asset fails with EACCES; an unprovisioned file yields ENOENT.
- CRT and Win32 reads share the same broker object and cursor, even for
  DuplicateHandle. A protected or metadata-only handle cannot be closed
  through this bridge. Module-private cleanup is registered with the init
  provider at its first namespace dispatch. Stream operations after cleanup
  are barred. No flushing simulated against an unimplemented writer.
- Initial policy is synchronous unbuffered reads. Read-only binary streams can switch
  to bounded _IOFBF/_IOLBF before use. A caller-owned buffer is checked at
  each use. The STL streambuf may consume the published window directly;
  forged base, position or remaining count stops dispatch. Preserving
  unread state while independently seeking the same object is not supported.
- Text mode translates CRLF, stops at Ctrl-Z, reports positions in original
  bytes and implements one character of pushback. Byte I/O is limited to
  2 MiB per call; automatic buffers are at most 4 KiB, caller buffers 32 KiB.
  Recursive locks are owned by the active TEB and thread ID. Contention
  requires a scheduler and stops rather than pretending acquisition.
- Tests read the five signed files, compare bytes and offsets, exercise
  streambuf changes, bridge to Win32 ReadFile through a duplicate, verify
  protected-close handling and execute real _cexit cleanup of 13 open streams.

References: Microsoft Learn [_fileno](https://learn.microsoft.com/en-us/cpp/c-runtime-library/reference/fileno),
[_get_osfhandle](https://learn.microsoft.com/en-us/cpp/c-runtime-library/reference/get-osfhandle),
[_fsopen](https://learn.microsoft.com/en-us/cpp/c-runtime-library/reference/fsopen-wfsopen),
[freopen](https://learn.microsoft.com/en-us/cpp/c-runtime-library/reference/freopen-wfreopen),
[setvbuf](https://learn.microsoft.com/en-us/cpp/c-runtime-library/reference/setvbuf).

## Output and console profile

- The ordinary GUI launch profile is detached: no parent PID, no console,
  no writable install image and no host stdout. AttachConsole distinguishes
  an absent process (including nonexistent parent: ERROR_INVALID_PARAMETER)
  from the existing PID without a console (ERROR_INVALID_HANDLE). This is
  not a general AttachConsole implementation or a claim to create a console.
- Unattached and read-only outputs return actual failure and set EBADF.
  The supervisor may explicitly opt into private diagnostic capture, for
  stdout or stderr, before VM seal. This is absent from ordinary launch.
  A capture has no OS handle and _get_osfhandle on it is not admitted.
- All writes are synchronous. Text LF becomes CRLF and nonrepresentable
  initial-C wide characters fail with EILSEQ. Binary wide output is UTF-16LE.
  fwrite returns whole elements; _write returns source bytes. No-space
  failure never commits a partial record to the 64 KiB capture. The collector
  is scrubbed on release. No guest can change its destination or register one.
- Formatted output shares the checked Win64 va_list formatter with buffer
  output. Both host test modes verify actual text, binary, formatted,
  detached, failed-pointer and capacity behavior. The registered streams
  are closed during normal CRT cleanup, not through a dummy callback.

Microsoft Learn: [AttachConsole](https://learn.microsoft.com/en-us/windows/console/attachconsole),
[_write](https://learn.microsoft.com/en-us/cpp/c-runtime-library/reference/write),
[fputwc](https://learn.microsoft.com/en-us/cpp/c-runtime-library/reference/fputc-fputwc).

## Volatile profile volume

With the trusted RAM volume attached before sealing, C:\KamenOS paths
use its existing broker. The immutable C:\Mozilla installation and
unattached GUI streams keep their previous policies. Run:

    sh compat/firefox/test_crtvolume.sh /path/to/verified-closure

The 16 CRT slots can now include private profile files. Open modes are
r/w/a, plus for update, t/b, x for create-new w mode, and N/S/R hints.
The four _SH_DENY* policies are checked by the same handle broker as
Win32. Input and output use the actual shared cursor. A file's byte
view is reacquired after every trip to the guest: another handle may
have changed its allocation. A writable stream is unbuffered; unsupported
buffering is rejected. Writes are staged and translated before commit.
No storage is mounted by guest code or inferred from an install path.

An update stream needs positioning or intervening EOF before switching
from read to write, and positioning or fflush before switching back.
Each append is sent to EOF irrespective of positioning. A text a+ strips
a final DOS EOF byte, binary a+ preserves it. freopen can attach a
standard stream to a private file; it still cannot access host stdout.

Optimized and sanitizer tests include shared CRT/Win32 reads and writes
through a duplicated handle, truncation refusal while exclusive, mode
changes and CRLF, gap zeroing, automatic cleanup of redirected stdout,
OOM without a partial record, immutable image checks and cross-mount
rename denial. The mounted data is ephemeral and not eligible for PE
loading.

[MSVC fopen](https://learn.microsoft.com/cpp/c-runtime-library/reference/fopen-wfopen)
[MSVC sharing](https://learn.microsoft.com/cpp/c-runtime-library/reference/fsopen-wfsopen)
