# Firefox installation file identity and read-only I/O

This private Win64 provider supplies the installation-file lookups in Mozilla's
[FileUniqueId](https://github.com/mozilla-firefox/firefox/blob/FIREFOX_157_0_RELEASE/widget/windows/WinHeaderOnlyUtils.h#L394-L487).
It appears on the real [launcher](https://github.com/mozilla-firefox/firefox/blob/FIREFOX_157_0_RELEASE/browser/app/winlauncher/LauncherProcessWin.cpp#L273-L279)
[SameBinary](https://github.com/mozilla-firefox/firefox/blob/FIREFOX_157_0_RELEASE/browser/app/winlauncher/SameBinary.h#L61-L127)
source path. This is static source evidence, not an assertion that the
browser has reached that call. No parent process, host path, arbitrary DLL,
new application, substitute browser, or browser-policy change is involved.

## Invariants

* Recheck the OpenPGP-authenticated Firefox 157.0 win64 en-US installer,
  the full 73-file extracted-core digest and each of the five supplied images
  with the acceptance verifier. The digest prefixes used for file indexes
  are **not** authentication. manifest.py checks every filename and index for
  case/identity collisions across all 73 names and rejects zero identifiers.
* The installed objects are the authenticated immutable launcher inputs, not
  the guest's memory image. The first 32 bits of the core manifest SHA-256
  form this virtual volume's serial. The first 64 bits of each file SHA-256
  form its unique index within that volume. Both are interpreted numerically
  from hexadecimal and zero-extended in the extended ABI. Case variants use
  the same object identity. Duplicate handles do not create a new identity.
  No virtual address, handle value or guest-controlled role is used as an ID.
* The only admitted path names are the supplied originals directly under
  C:\Mozilla, ASCII case-insensitive, in the two-image or five-image signed
  input order. No directory services, host device paths, alternate streams,
  UNC, drive-relative or parent traversal, arbitrary read, write, creation,
  truncate, delete, mapping or privilege elevation. The native alias below
  names exactly the same files on the same virtual volume.
* [CreateFileW](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-createfilew)
  still accepts the confirmed FileUniqueId request: zero data access, share
  read/write/delete, NULL security attributes, OPEN_EXISTING,
  FILE_FLAG_BACKUP_SEMANTICS, NULL template. The flag confers no privilege.
  The only data-access variant accepts GENERIC_READ, share including READ,
  OPEN_EXISTING, null security and template, normal flags with an optional
  sequential-scan hint. No async or exclusive access. Handles are typed
  process-owned objects. CloseHandle, NtClose and duplication use the same
  broker. Metadata-only opens cannot be upgraded to read data.
* [ReadFile](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-readfile)
  reads synchronous chunks directly from the authenticated **raw** bytes,
  never from a relocated memory image. Preflight guest output permissions
  and reject overlapped I/O or physically aliased count and data buffers.
  A short final read or zero bytes at EOF succeeds. The cursor is shared
  across duplicated handles, independent across opens, and scrubbed on
  last close. [SetFilePointerEx](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-setfilepointerex)
  supports FILE_BEGIN, FILE_CURRENT and FILE_END. Negative resulting seeks,
  arithmetic overflow and invalid outputs do not move the cursor.
* GetFileAttributesW and
  [GetFileAttributesExW](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-getfileattributesexw)
  use the same case-insensitive file index, sizes, zero timestamps, and
  FILE_ATTRIBUTE_READONLY as by-handle lookups. The extension supports
  GetFileExInfoStandard only. No writable directories are implied.
* [SearchPathW](https://learn.microsoft.com/en-us/windows/win32/api/processenv/nf-processenv-searchpathw)
  checks exactly the virtual installation directory, either as the private
  profile's sole default search location or as an explicit path. No host
  lookup, fallback drive, path lists or parent traversal. Extension lookup,
  required length, canonical UTF-16 output and optional guest filename pointer
  use the same immutable directory. This lookup grants no executable access.
* [NtOpenFile](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntopenfile)
  accepts only the native DOS-device prefix \??\C:\Mozilla\ for these files,
  never a global NT namespace path, guessed parent image or arbitrary device.
  It validates the 48-byte [OBJECT_ATTRIBUTES](https://learn.microsoft.com/en-us/windows/win32/api/ntdef/ns-ntdef-_object_attributes)
  and counted 16-byte [UNICODE_STRING](https://learn.microsoft.com/en-us/windows/win32/api/ntdef/ns-ntdef-_unicode_string)
  descriptor; no reliance on a trailing terminator or ignored suffix after
  an embedded NUL. Requests must use OBJ_CASE_INSENSITIVE, no root/security
  data, SYNCHRONIZE | FILE_READ_ATTRIBUTES, share 7, and only
  [FILE_SYNCHRONOUS_IO_NONALERT | FILE_OPEN_FOR_BACKUP_INTENT](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-zwcreatefile).
  These are metadata-only broker handles: no FILE_READ_DATA or writes.
  Both output regions must be writable and distinct before allocation.
  Success publishes FILE_OPENED in IO_STATUS_BLOCK and the handle. Absent
  files return STATUS_OBJECT_NAME_NOT_FOUND and FILE_DOES_NOT_EXIST.
  Pre-I/O validation failures write no output. NTSTATUS does not alter TEB
  LastErrorValue. Duplicates can narrow rights only.
* [GetFileInformationByHandleEx](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-getfileinformationbyhandleex)
  supports only FileIdInfo, returning exactly 24 bytes of
  [FILE_ID_INFO](https://learn.microsoft.com/en-us/windows/win32/api/winbase/ns-winbase-file_id_info).
  The 52-byte [legacy record](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/ns-fileapi-by_handle_file_information)
  uses the same serial/index in its DWORD fields. Attributes are read-only,
  length is the actual unmodified file size, link count one. This virtual
  filesystem has no timestamp support, for which Microsoft specifies zero.
  Both representations compare equal under Mozilla's fallback packing.

## Current-process standard handles and file type

[The launcher](https://github.com/mozilla-firefox/firefox/blob/FIREFOX_157_0_RELEASE/browser/app/winlauncher/LauncherProcessWin.cpp#L535-L538)
takes three standard handles. Its [process-attribute code](https://github.com/mozilla-firefox/firefox/blob/FIREFOX_157_0_RELEASE/browser/app/winlauncher/ProcThreadAttributes.h#L36-L48)
checks file types before requesting inheritance. This provider never grants
inheritance and never creates synthetic input, output, console or pipe objects.

* [GetStdHandle](https://learn.microsoft.com/en-us/windows/console/getstdhandle)
  and [SetStdHandle](https://learn.microsoft.com/en-us/windows/console/setstdhandle)
  access the packed current-process [Win64 parameter slots](https://github.com/wine-mirror/wine/blob/master/include/winternl.h#L736-L746).
  GUI process defaults are NULL, not an INVALID_HANDLE_VALUE error.
  A stored integer is not validated, duplicated or interpreted at this step.
  The trusted layout, not a mutable guest PEB pointer, locates each slot.
* [GetFileType](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-getfiletype)
  recognizes an actual live file on this install volume as FILE_TYPE_DISK;
  unsupported object types, stale or foreign handles are not files. No
  standard-slot value grants access without independent broker validation.
* This Firefox-only dispatcher shares operation numbers 0x355 and 0x365
  with separate M9 pipe and file fixtures; do not combine their routers.

## Integration

Use only with the Firefox launcher's own broker and checked trap dispatcher,
not the separate Finder/Reader 0x360 file provider. Include
compat/firefox/kwin_ff_identity.[ch] and kwin_ff_manifest.h in that private
build after kwin_ff_handles.[ch] gains typed metadata objects. Register a
zeroed struct kwin_ff_identity with kwin_ff_identity_add(&ids, i,
input[i].name, input[i].start, input[i].bytes, input[i].digest) only after
verify_source authenticates each immutable input. Call
kwin_ff_identity_enable(&ids, &handles) after the invoke and handle maps and
before sealing. Do not retain ids after discarding its broker or sources.
Route lowercase kernel32.dll exactly, and api-ms-win-core-file-l1-1-0.dll only
for CreateFileW; ntdll.dll only for NtOpenFile; SearchPathW only through
api-ms-win-core-processenvironment-l1-1-0.dll. Use kwin_ff_identity_import, kwin_ff_identity_op,
kwin_ff_identity_call. Observe all mandatory admission rules regardless of
whether an import is recognized. No unsupported imported function may be
silently treated as implemented.

## Reproduce

From the same source tree containing the authenticated acceptance verifier,
launcher broker, normal kernel VM/process sources and startup:

    make -C compat/firefox-identity RELEASE=/absolute/path/to/release check sanitize freestanding

The expected prepared input is RELEASE/verified-closure. To regenerate the
metadata table after deliberately reviewing a new authenticated release:

    python3 -B compat/firefox-identity/manifest.py --release RELEASE --inputs RELEASE/verified-closure --write

The host runner exercises the production Win64 argument gate, VM page checks,
typed broker and process TEB with two concurrently isolated VMs. It checks
metadata for all five inputs, DOS/NT and extended/legacy equality, case aliases, restrictive
open flags, structured errors, foreign and stale handles, protected close,
event separation, bad stack frames, inaccessible and cross-page destinations,
broker exhaustion and cleanup. It executes no PE code. This is not a guest
launch, a general Win32 filesystem, or a full Firefox runtime.
