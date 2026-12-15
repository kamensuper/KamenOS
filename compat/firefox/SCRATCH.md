# Per-process volatile profile volume

A signed launcher namespace now has a RAM-backed volume at C:\KamenOS,
separate from the immutable, authenticated C:\Mozilla image installation.
The precreated Temp and AppData\Local and AppData\Roaming directories
match the guest profile layout; TEMP and TMP remain C:\KamenOS\Temp.
Paths do not name a directory on the build computer. No host files, devices,
shared guest mounts or writable PE image mappings are introduced. A fresh
guest gets a new empty volume; teardown discards all content. There is no
cross-process profile sharing or persistence here. This is not a browser demo.

## Authority and bounds

* Supervisor-owned, opt-in, pre-seal volume attached to the authenticated
  file identity. The loader, SearchPathW and installed native-image checks
  still use only their existing authenticated providers. Copying an installed
  PE into scratch produces inert bytes, never a new executable mapping.
* 256 nodes including five fixed directories; 16 MiB committed file data,
  8 MiB per file, page-rounded capacity with bounded incremental growth.
  Allocations are lazy. Seek beyond end does not allocate until a write or
  explicit extension. New bytes and holes are zero-filled. Full-volume or
  allocator errors never advance the cursor. Space is reported for the
  named mount, not the physical disk. No per-user charges or real FS access.
* Names are private absolute paths with bounded ASCII UTF-16 components,
  case-insensitive lookup, no device names, traversal, redirects, short-name
  aliases or alternate data streams. A missing leaf (2) is distinct from a
  missing parent (3), a read-only target (5), and a sharing conflict (32).
  The fixed working directory remains C:\Mozilla. No links or reparse points.
* The NT broker's KFFH_TEMP type has a per-open file cursor and sharing
  contract. DuplicateHandle shares the underlying cursor and cannot elevate
  access. Independent opens have independent positions; simultaneous sharing
  is checked in both directions. Delete-pending files are reclaimed after
  the final handle retires, on next mount use or teardown. Search cursors
  are separate, bounded to 16, and use stable per-file serials to avoid
  slot reuse. The volume is synchronous and serialized on the existing
  one-CPU supervisor. No overlapped I/O, async callbacks, or guest execution.
* Cross-page arguments and transfer counts are preflighted; overlapping
  outputs via aliases of the same physical section are rejected. The CRT
  adapter takes supervisor-owned name and byte copies. Its optional data
  view requires explicit read permission; metadata-only views never expose
  readable file contents. Release streams before this volume, then retire
  the broker. The scratch provider does not read ambient OS process state.

## Implemented paths

The existing Win32 identity and find providers delegate authenticated
scratch requests through a private callback. This preserves the ordinary
import denominator and existing immutable namespace (including builds
which never attach the optional volume). ReadFile, SetFilePointerEx,
CreateFileW/2, GetFileType, file identity, attributes, queries, directory
creation/removal, deletion, CopyFile2, FindFirstFileExW/FindNextFileW/
FindClose, and GetDiskFreeSpaceExW use actual volume contents. SetFileTime
and SetFileInformationByHandle support explicit times, disposition and EOF.
There are no automatic wall-clock timestamps; unsupported metadata requests
are rejected. NtQueryObject reports the live file type and DOS-device name.

Four additional KERNEL32 names are available for the mounted volume
(0x330–0x333): WriteFile, SetEndOfFile, FlushFileBuffers, MoveFileExW.
These are not counted as new ordinary imports in the first five images.
Flush has no dirty queue to drain: writes already commit synchronously in
RAM, not to permanent storage. Move supports same-volume file or empty
directory renames and an optional replace-existing-file flag; in-use
destinations and nonempty directory renames are rejected. Installation
writes remain denied. Files may be copied from an authenticated image
to the private medium, never back into the installation. Unsupported copy
flags, callbacks, remote paths, and security descriptors do not gain rights.

## Reproduction

From the source root, with the five separately release-verified input files:

    python3 -B compat/firefox/tests/check_find.py INPUTS --scratch --no-sanitize
    python3 -B compat/firefox/tests/check_find.py INPUTS --scratch
    python3 -B compat/firefox/tests/check_filemeta.py INPUTS
    python3 -B compat/firefox/tests/check_query.py INPUTS
    bash compat/firefox/tests/check_handles.sh

The scratch test reruns the immutable installation regression, then exercises
two independent guest address spaces, actual broker duplications, process
boundaries, read/write/seek, truncation, explicit file times, metadata,
file enumeration, cross-mount copy of authenticated data, name changes,
stale handles and cursors, allocation failure, caps, overlapping physical
views, and teardown with no outstanding supervisor allocations. It is
host-side validation of production guest services, not PE execution.
The separate CRT volume adapter adds test_crtvolume.sh.

API references: [CreateFileW](https://learn.microsoft.com/windows/win32/api/fileapi/nf-fileapi-createfilew),
[ReadFile](https://learn.microsoft.com/windows/win32/api/fileapi/nf-fileapi-readfile),
[WriteFile](https://learn.microsoft.com/windows/win32/api/fileapi/nf-fileapi-writefile),
[SetFilePointerEx](https://learn.microsoft.com/windows/win32/api/fileapi/nf-fileapi-setfilepointerex),
[SetEndOfFile](https://learn.microsoft.com/windows/win32/api/fileapi/nf-fileapi-setendoffile),
[FlushFileBuffers](https://learn.microsoft.com/windows/win32/api/fileapi/nf-fileapi-flushfilebuffers),
[MoveFileExW](https://learn.microsoft.com/windows/win32/api/winbase/nf-winbase-movefileexw).
