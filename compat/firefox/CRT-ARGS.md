# Firefox Win64: argument vectors and integer conversion

This cumulative, source-only KamenOS overlay includes the prior NT/CRT
providers, their section-alias corrections, the command-line adapter, a
minimal ownership accessor patch and host tests. It includes no Mozilla
or Microsoft binaries. This is not a browser release or a runnable ISO.

Use a fresh copy of the M9 or later launcher tree. If kwin_memory_owned_by
is absent, apply the tiny ownership patch once. Run from the source root:

    patch -p1 < compat/firefox/crt-memory-owner.patch
    sh compat/firefox/test_ntstrings.sh
    sh compat/firefox/test_crtstrings.sh /path/to/verified/core
    sh compat/firefox/test_crtargs.sh /path/to/verified/core

Verify Mozilla's hash manifest and release installer separately. The last
two scripts check the five matching unmodified Firefox 157.0 x64 en-US
binary SHA-256 values before read-only inspection. Neither executes a PE.
See NT-STRINGS.md and CRT-STRINGS.md for the companion providers, limits
and compiler requirements. The legacy M9 VM has no aliasing section views.
For later VMs with those views, the combined source requires a VM-provided
kwin_vm_overlap; never substitute a virtual-address test in that case.

## Results

The argument and integer adapter added 11 exact services. Every export
corresponds to a real ordinary import in the checked five-image closure:
five sites in firefox.exe, six in mozglue.dll, one in msvcp140.dll, one in
vcruntime140.dll and none in vcruntime140_1.dll. That is 13 additional
sites, or 94 total with the NT and CRT providers in this archive. There
are 806 ordinary sites across the five original files. The count is not
a percentage of launch readiness or an assertion of process startup.

Each of the optimized and ASan/UBSan tests passed 15,901 assertions on
M9 and on a section-aware launcher snapshot. Cases include all 35 supported
radices, boundary values, signed saturation, errno, end pointers, the full
256-argument startup limit, embedded quotes, long backslash runs, empty
arguments, spaces, tabs, non-ASCII text, spoofed guest metadata and rejected
wildcard requests. No IAT writes, PE entry, TLS callbacks or guest boot
occur in these tests.

## Integration

Use the four kwin_crtargs functions in kwin_crtargs.h. Enable one zeroed
state record on the VM after the bridge and before sealing. Resolve exact
contract names only; reject collisions with other providers. The op filter
owns 0x3e2 through 0x3ec. At runtime the process and kwin_crtstrings passed
to kwin_crtargs_call must share that owner. False means stop. No service is
authorized by an image's presence or a mutable pointer stored by the guest.

The supervisor parses the canonical quoted command line serialized by the
existing KamenOS startup packer, never a guest-selected PEB, TEB or host
process command line. It performs a validation pass before writing a count,
pointer cells, terminated vectors and text into 26 private RW/NX pages at
0x4e090000. Wide vectors preserve UTF-16. Narrow vectors use Windows-1252;
unrepresentable input stops, not silent substitution. Wildcard expansion
is unavailable: an expanded request with a wildcard is rejected.

Integer parsing handles Windows 32-bit int/long and unsigned 64-bit widths.
This initial C-locale profile has a 1 MiB scan cap. Non-ASCII wide numeric
input, malformed hexadecimal prefixes, invalid bases and unsupported
invalid-parameter callbacks stop rather than inventing semantics. There is
no locale change, handler registration, mutable CRT environment, exception
dispatcher, entry sequencing or new process permission in this patch.
Full image, mitigation, provider and lifecycle checks remain mandatory.

## References

* [Microsoft C command-line parsing](https://learn.microsoft.com/cpp/c-language/parsing-c-command-line-arguments?view=msvc-170)
* [CRT argument globals](https://learn.microsoft.com/cpp/c-runtime-library/argc-argv-wargv?view=msvc-170)
* [strtol and wcstol](https://learn.microsoft.com/cpp/c-runtime-library/reference/strtol-wcstol-strtol-l-wcstol-l?view=msvc-170)
* [64-bit unsigned conversion](https://learn.microsoft.com/cpp/c-runtime-library/reference/strtoui64-wcstoui64-strtoui64-l-wcstoui64-l?view=msvc-170)
* [atoi range behavior](https://learn.microsoft.com/cpp/c-runtime-library/reference/atoi-atoi-l-wtoi-wtoi-l?view=msvc-170)
* [Secure integer formatting](https://learn.microsoft.com/cpp/c-runtime-library/reference/itoa-s-itow-s?view=msvc-170)
