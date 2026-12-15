# Win64 API-set function routing lab

This tests **37 named functions across nine specific contract versions**,
not nine complete Windows API sets. They are the intersection of KamenOS
process, DLL, time and memory services with API-set calls in the inspected
Firefox 157.0 x64 en-US distribution. For example, 24 of the pairs occur in
mozglue.dll. The executable exercised here is our own Contracts.exe, not
that DLL or Firefox. No third-party executable is bundled by this lab.

## How it works

The virtual name is resolved before physical module lookup, using the
explicit contract and function pairs in [contracts.inc](contracts.inc).
Contract names ignore ASCII case and allow omission of the DLL extension;
functions remain case-sensitive. Unknown versions, symbols on the wrong
contract, ordinal-only requests, and physical files attempting to occupy
the virtual namespace are refused. No wildcard redirect, automatic version
downgrade or fallback to disk is provided. Other labs do not opt in.

The registration routine requires a real, registered KamenOS Kernel32
bridge, with each selected symbol mapped to its expected read-execute
service address and bytes. The table contains only callable services. A
PE import entry alone does not encode a trustworthy function/data type;
the target is checked instead. The loader rejects an actual data export
rather than inventing a function for it. Successful LoadLibrary requests
return a reference to the canonical builtin host, not a fabricated PE
header for a nonexistent file. GetProcAddress on this handle looks up the
host's explicitly supported exports. No Windows DLL is copied here.

## What the proof checks

1. A hash-pinned, CRT-free MinGW x64 client imports those 37 functions
   through the nine contracts plus ExitProcess from Kernel32. All 37
   service operations must actually be observed. It exercises heap,
   virtual memory, clocks, loader references, TLS, startup, process and
   thread identity, and last-error state. It loads three contracts at
   runtime, calls an export, checks two negative lookups, returns every
   acquired library reference and exits 42 in user mode.
2. An unsupported version and a real symbol requested on the wrong
   contract both fail before entry. The full staged bytes must be
   unchanged after either failed bind. A third file, data.dll, exports
   only a variable in a non-executable section; its registration must
   fail with a specific export error.
3. A new copy of the positive client must pass again. The kernel checks
   exact allocator recovery after every one of the five cases. The
   expected final marker is `KWIN-APISET: summary pass=5 fail=0`.

## Reproduction

From the source root, using the usual KamenOS tools:

    make -C compat/apiset check sanitize
    make -C compat/apiset rebuild       # optional MinGW GCC 14-posix, binutils 2.44
    make -j3 kwin-apiset-iso
    python3 -B compat/tests/boot_guest.py build/kamenos-win64-apiset.iso out-bios --cpu qemu64 --protect --checker --timeout 45
    python3 -B compat/tests/boot_guest.py build/kamenos-win64-apiset.iso out-uefi --cpu qemu64 --protect --checker --timeout 45 --ovmf-code "$OVMF_CODE" --ovmf-vars "$OVMF_VARS"
    python3 -B compat/apiset/tests/check_apiset.py out-bios/serial.log --selftest
    python3 -B compat/apiset/tests/check_apiset.py out-uefi/serial.log --selftest

The host test inspects PE data, all 37 by 37 contract/function combinations
and the actual VM backend without executing guest code. The transcript
checker separately validates recorded guest markers and rejects 13
mutated controls. A transcript alone cannot prove the machine booted.

The opt-in token is `kwin-apiset` after `kwin-threads`. This is not a
general ApiSet schema implementation, CRT, delay loader or arbitrary PE
launcher. See [Microsoft: Windows API sets](https://learn.microsoft.com/en-us/windows/win32/apiindex/windows-apisets).
