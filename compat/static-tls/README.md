# Static PE TLS installer

This is the pre-entry adapter used by the separate lifecycle lab. It is
not the dynamic TlsAlloc API, an arbitrary PE launcher or a full Windows
loader. The ordinary kwin_pe_check_start policy still refuses TLS images.
The lab uses a dedicated path for its own bounded, already staged PE files.

## Contract

1. Parse and stage each PE with the checked PE plan. Apply relocations,
   finish the import binding, map the exact PE headers read-only, map each
   section with planned permissions, and provision the stack and process.
2. Before sealing the inactive private VM, call kwin_tls_install with
   actual PE images in dependency order, omitting synthetic API handles.
   Keep the plans and VM immutable throughout the call. Abandon the entire
   VM on failure. No TLS-bearing images means the vector stays null.
3. For each TLS-bearing module the installer writes its assigned DWORD
   index at AddressOfIndex. TEB+0x58 contains a guest pointer to a private
   array of guest pointers, indexed by that DWORD. The initialized template
   uses relocated VAs, copied from [StartAddressOfRawData, EndAddressOfRawData);
   SizeOfZeroFill bytes are zeroed after it. The original template is not
   the live thread data. The 64 dynamic API slots at TEB+0x1480 remain
   separate and are not reserved by this adapter.
4. Only after sealing, route the returned ordered callback list through
   the caller's validated CPL3 gate. The adapter reports callback addresses;
   it never executes them. The lifecycle driver owns all notifications,
   initialization failure, teardown and re-entry limits.

At most 128 inputs, 128 callbacks total, 4 MiB including the vector and
alignment, 8 KiB maximum alignment. The RW/NX private mapping starts at
0x4c000000. No image, stack or stack guard may occupy this reservation.
Headers, initialized spans, writable indices, callback arrays, execution
permissions and callback targets are checked against the supplied PE plan
and actual VM. Restrictive lab policy: the directory is exactly 40 bytes;
each initialized span must be contiguous in one file-backed section;
callback targets belong to the same module. The optional Relay extension captures the same
layout before any user-mode invocation to create a fresh second vector.
This deliberately rejects modules with callbacks; general DLL thread
notifications and arbitrary thread creation are not implemented.

## Reproduction

From the source root, with the sibling lifecycle fixtures present:

    make -C compat/static-tls check sanitize

The host tests use the real PE parser, relocator, VM implementation and
process builder with a simulated CPU register backend. They never execute
guest code. They test two re-based images, separate writable copies,
callback order, alignment and zero-fill, quiet no-TLS handling, an empty
template, dynamic slot independence, two isolated processes, exact
capacity cases, 39 malformed variants and six injected allocation
failures. The additional worker cases deliberately dirty the untrusted
raw template, primary data, future worker data and TEB after seal; a
new worker must still use its pristine kernel snapshot, not guest data. An explicit accounting shim checks that each case releases every
kernel-side allocation. The independent BIOS and UEFI lifecycle test
executes the real fixture code in user mode.

See Microsoft's [PE format: .tls section, directory and callbacks](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format#the-tls-section).
