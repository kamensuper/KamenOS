# Immutable install queries

Five KERNEL32 names account for eight ordinary imports in the pinned launcher closure: three in firefox.exe and five in msvcp140.dll. The provider is paired with the existing signed-install identity broker and trusted current-directory snapshot (kwin_crtcwd.h). No host disk or other process is opened.

* FindFirstFileExW, FindNextFileW and FindClose enumerate only registered assets under C:\Mozilla, or the one Mozilla directory in C:\. A basename uses the trusted install directory. Standard/basic records are 592-byte WIN32_FIND_DATAW structures. The immutable store has no 8.3 aliases, timestamps or alternate data streams. Sizes match the by-handle broker. Searches support literal names, * and ? in the final component, case-sensitive requests, the large-fetch hint and a directory-only filter. Extended DOS wildcards, device paths, traversal, redirects and arbitrary subtrees are not supported. Search handles are separate from file handles, bounded to 32 simultaneous cursors and retired with FindClose. Failed output writes do not advance a cursor.
* GetDiskFreeSpaceExW reports the logical packed medium, not an actual host volume: sum of the registered file sizes and zero writable/free space. The three optional 64-bit outputs are validated together, including section aliases. NULL path uses the trusted current volume.
* CreateFile2 resolves the same exact, case-insensitive absolute paths and returns the same broker handles as CreateFileW. It accepts OPEN_EXISTING with GENERIC_READ, share-read, normal attributes and optional sequential-scan hint; the restricted metadata-only backup-semantics request is also supported. It never writes, creates, truncates or deletes an installation file.
* Unsupported options or flags return ERROR_NOT_SUPPORTED (50). Invalid arguments yield 87; unauthorized modifications return ERROR_ACCESS_DENIED (5); malformed or inaccessible guest buffers return ERROR_NOACCESS (998). Invalid or retired cursors yield 6, no match 2, exhaustion 18 and unknown roots 3. Successful calls preserve last error.

Run from source root:

```sh
python3 -B compat/firefox/tests/check_find.py /path/to/verified-closure
python3 -B compat/firefox/tests/check_find.py /path/to/verified-closure --no-sanitize
```

The host tests authenticate input hashes, inspect the 806 normal import sites, exercise two independently sealed private guests, and round-trip initial bytes from each of the five signed-release input files through CreateFile2, ReadFile and CloseHandle. They do not execute or distribute those images.

References: [FindFirstFileExW](https://learn.microsoft.com/windows/win32/api/fileapi/nf-fileapi-findfirstfileexw), [FindNextFileW](https://learn.microsoft.com/windows/win32/api/fileapi/nf-fileapi-findnextfilew), [FindClose](https://learn.microsoft.com/windows/win32/api/fileapi/nf-fileapi-findclose), [CreateFile2](https://learn.microsoft.com/windows/win32/api/fileapi/nf-fileapi-createfile2), [GetDiskFreeSpaceExW](https://learn.microsoft.com/windows/win32/api/fileapi/nf-fileapi-getdiskfreespaceexw).

## Write requests on read-only installation media

The same namespace also owns seven KERNEL32 operations accounting for **nine**
more ordinary sites (four firefox.exe, five msvcp140.dll). This is an immutable
medium, **not writable profile or download support**. A request to change a
directory, attribute, link or file can only return an appropriate failure here.
All path classification uses the current VM's pinned set (two or five
payloads), its protected CWD and the install root; it never consults host
storage, follows a link, invokes guest callbacks, or edits a real file.

* CreateDirectoryW distinguishes a collision (183), missing parent (3), and new leaf under the read-only parent (5). Optional default 24-byte SECURITY_ATTRIBUTES may be supplied. Explicit descriptors are unsupported.
* RemoveDirectoryW distinguishes the nonempty Mozilla directory (145), drive root (5), wrong type (267), and missing directory (3). DeleteFileW and SetFileAttributesW distinguish a missing leaf (2), unknown parent (3), and read-only entry (5). SetFileAttributesW accepts only basic flags.
* CreateHardLinkW requires a non-directory source, null reserved parameter, and unused destination. CreateSymbolicLinkW accepts file/directory and unprivileged-create flags and can refer to an absent leaf; it cannot add a link. Colliding link names return 80.
* CopyFile2 returns a 32-bit HRESULT_FROM_WIN32 directly, preserving the guest last-error value. It validates both names and the optional 32-byte COPYFILE2_EXTENDED_PARAMETERS. A requested collision check reports an existing file (80) or directory (183). Cancellation before copying gives 1235. FAIL_IF_EXISTS, COPY_SYMLINK, NO_BUFFERING and NO_OFFLOAD are understood. Restart data, extension flags, or progress callbacks are unsupported (50); the installation does not provide a writable destination.
* The same bounded names as the listing provider are used, except that no wildcards, arbitrary subtrees, alternate streams, UNC, traversal, or device/host paths are authorized for modifications. No mutable scratch root is exposed here. On any future writable mount, route it through a separate broker before using this provider.

The find regression now checks 17 of 806 exact ordinary sites across the
two test namespaces. It verifies both mixed-case and relative names, cross-page
option records, invalid memory, collisions, cancellation, no extra handles,
and successful re-enumeration/reads of the original bytes after denied requests.

References: [CreateDirectoryW](https://learn.microsoft.com/windows/win32/api/fileapi/nf-fileapi-createdirectoryw),
[RemoveDirectoryW](https://learn.microsoft.com/windows/win32/api/fileapi/nf-fileapi-removedirectoryw),
[DeleteFileW](https://learn.microsoft.com/windows/win32/api/fileapi/nf-fileapi-deletefilew),
[SetFileAttributesW](https://learn.microsoft.com/windows/win32/api/fileapi/nf-fileapi-setfileattributesw),
[CreateHardLinkW](https://learn.microsoft.com/windows/win32/api/winbase/nf-winbase-createhardlinkw),
[CreateSymbolicLinkW](https://learn.microsoft.com/windows/win32/api/winbase/nf-winbase-createsymboliclinkw),
[CopyFile2](https://learn.microsoft.com/windows/win32/api/winbase/nf-winbase-copyfile2),
[copy options](https://learn.microsoft.com/windows/win32/api/winbase/ns-winbase-copyfile2_extended_parameters).
