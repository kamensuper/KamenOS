# Private file metadata

The two new kernel32 routes are MSVCP140.dll ordinary imports in the
authenticated release. They operate only on live handles in the calling
process. On the immutable install volume, both metadata and read handles
lack FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA and DELETE. No metadata,
position or content may be changed through either handle kind. On this
volume, valid requests fail with ERROR_ACCESS_DENIED instead of returning
a fabricated success. There is no host-file fallback.

* [SetFileTime](https://learn.microsoft.com/windows/win32/api/fileapi/nf-fileapi-setfiletime)
  validates optional Win64 FILETIMEs (including zero and all-ones sentinels).
* [SetFileInformationByHandle](https://learn.microsoft.com/windows/win32/api/fileapi/nf-fileapi-setfileinformationbyhandle)
  validates basic, counted UTF-16 rename, disposition, allocation and
  end-of-file inputs. This synchronous reader has no I/O priority queues.
  Unknown or query-only classes and malformed records report invalid
  parameters. Unsupported variants report not supported. An invalid,
  foreign, retired or wrong-kind handle has error 6. Unreadable records
  have error 998.

Run from source root:

    python3 -B compat/firefox/tests/check_filemeta.py /path/to/verified-closure
    python3 -B compat/firefox/tests/check_filemeta.py /path/to/verified-closure --no-sanitize

The tests use two independently sealed guest address spaces, the real
handle broker, ordinary signed input bytes, and exact bridge dispatch.
They check both metadata and first bytes again after refused changes.
These are provider tests, not execution of the original images.

When an optional private profile volume is registered, only that volume's
live handles can use its time, end-of-file and disposition hooks. A
FILE_BASIC_INFO request must be time-only, without unsupported change-time
or attribute mutations. The volume is responsible for operation-specific
rights and capacity checks. The provider tests use a supervisor observer
to verify marshaling, preflight, and propagation of errors; this observer
does not exercise the storage backend itself.
