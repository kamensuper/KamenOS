# Reader: the Win64 read-only file bridge

The opt-in Reader lab launches one reviewed PE32+ application, not an
arbitrary executable. Reader.exe contains the filenames and the UI, not
the document bodies or expected hashes. Its normal Win32 imports open,
seek, read and close two documents. The files are ordinary FalsFS entries
visible independently in a KamenOS terminal:

    cat /usr/share/kwin/guide.txt
    cat /usr/share/kwin/notes.txt

| Win32 name, ASCII case-insensitive | KamenOS boot image |
|---|---|
| C:\KamenOS\Docs\guide.txt | /usr/share/kwin/guide.txt |
| C:\KamenOS\Docs\notes.txt | /usr/share/kwin/notes.txt |

## Scope and boundaries

* The launcher requires a single live RAM boot module. No paired USB
  volume, fallback blank root or extra VFS mount qualifies. Before
  entering the guest, the kernel checks and snapshots **both** regular
  files via the native VFS. Each may contain 0–16,384 bytes. Missing,
  oversized or unreadable data prevents startup and releases both buffers.
* Guest path input is bounded UTF-16. Only the exact ASCII names above
  match, ignoring ASCII letter case. No guest string is used as a native
  pathname. There is no current-directory lookup, traversal, UNC, device
  namespace, alternate data stream, directory enumeration or host access.
* All later operations consult the per-VM snapshot. F5 closes/reopens a
  handle and rereads that snapshot; it does not refresh the live volume.
  Documents deliberately remain stable if a native app changes the files.
* CreateFileW supports GENERIC_READ, OPEN_EXISTING and synchronous normal
  mode only. File-share conflicts are checked between read handles.
  Eight independent file slots have non-recycled, process-checked tokens.
  CloseHandle handles only live file tokens in this fixture. A snapshot
  release drops outstanding handles on every exit, including faults.
  WriteFile remains the existing stdout/stderr diagnostic bridge, never
  a filesystem writer.
* ReadFile returns a successful zero count at EOF. SetFilePointerEx supports
  BEGIN, CURRENT and END with an intentional position cap of INT64_MAX
  even for BEGIN. Other supported queries are GetFileSize, GetFileSizeEx,
  GetFileAttributesW (read-only), and GetFileType (disk). No overlapped
  I/O, mappings, write access or general Win32 filesystem is implied.

## Checks

From the source root:

    make -C compat/files check sanitize
    make -C compat/reader-test verify

The host checks use the production file service, Win64 virtual memory,
FalsFS and VFS on a private RAM image. The second command rebuilds with
MinGW-w64 and compares the reviewed PE and generated header byte-for-byte.

In the guest click to switch documents, Space for the next page, Home
to rewind, F5 to reopen, Left to switch back, Alt+F4 to close. The test
also supports Up/Down, PgUp/PgDn, End, Right, and wheel navigation. The
included text demo expects printable ASCII with LF or CRLF and at most
512 logical rows after wrapping at 96 columns. App logs report FNV-1a
of the bytes actually read, not a stored manifest. These checks exercise
a controlled GUI fixture, not a Windows browser.
