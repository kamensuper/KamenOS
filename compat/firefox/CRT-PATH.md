# Win64 CRT local-drive names and read-only install policy

Apply 00-cwd.patch first unless kwin_crtcwd.h is already present, then the
normal provider, namespace and independent acceptance patches. Run:

    sh compat/firefox/test_crtpath.sh /path/to/verified-closure

_wfullpath expands supported local DOS paths lexically from the same
trusted startup snapshot as GetCurrentDirectoryW. Relative and rooted
names, separators, dot components and legal parent adjustments work
without proving that a named file exists. _wgetcwd reads this same
snapshot. A null destination allocates from the guest process heap; tests
free it through the real CRT. No native pathname or host handle is used.

The installation is deliberately immutable. There is no Win32 working
directory setter. _wchdir succeeds only for the existing CWD, and never
claims a different current directory was installed. _wremove and _wrename
distinguish authenticated read-only files from nonexistent names. _wrmdir
reports a nonempty directory for a populated root or install directory.
Writes, renames and removals cannot affect the virtual installation.
When an optional private profile volume is mounted before sealing,
_wremove, _wrename and _wrmdir on its canonical paths use the same
broker as Win32, including sharing checks, no-overwrite rename,
cross-mount refusal and actual guest-only deletion. The working directory
does not move and no host filesystem operation is made.

Only the startup drive and up to 260 UTF-16 code units are handled. UNC,
device, alternate streams, unknown drives, drive-relative spelling and
walking above the drive root are rejected. Shadowing the PEB in guest
memory does not alter any trusted name. Unsupported invalid-parameter
handler cases stop rather than pretending to continue.

Microsoft Learn: [_wfullpath](https://learn.microsoft.com/en-us/cpp/c-runtime-library/reference/fullpath-wfullpath),
[_wgetcwd](https://learn.microsoft.com/en-us/cpp/c-runtime-library/reference/getcwd-wgetcwd),
[_wrename](https://learn.microsoft.com/en-us/cpp/c-runtime-library/reference/rename-wrename).
