# Firefox launch guard: actual evidence and remaining execution conditions

This is admission code, not a way to run arbitrary Windows applications. The caller must match the signed release manifest and exact SHA-256 values of Windows x64 Firefox 157.0: firefox.exe, mozglue.dll, msvcp140.dll, vcruntime140.dll and vcruntime140_1.dll. The source archive does not include those binaries. The caller supplies inert, unpublished output of kwin_pe_stage at the actual non-overlapping guest bases. Do not mix files, plans or staging generations.

## Checks supported now

* The launcher and mozglue have 303 and 553 eligible table entries in their metadata. Their normalized RVA tables are independently pinned.
* The CRT guard reader explicitly checks all 320 bytes of each configuration, validates the five-byte row geometry and suppression metadata for GFIDs, taken IAT and EH continuations, validates the linked volatile ranges, and checks the bounded shape and full table digest of VCRUNTIME140's three dynamic override records. Nothing evaluates a CPU feature expression or rewrites a thunk.
* The combined index covers all 2,186 GFID rows. Of those, 6 are FID-suppressed, 865 have export suppression metadata, and 4 otherwise-ordinary entries participate in unresolved dynamic overrides. The remaining 1,311 are metadata-only candidates. The conservative deny policy does not infer a grant from export discovery, an arbitrary offset in RX memory, a valid exception continuation, an import stub, or a nearby aligned address.
* After source verification, the supervisor may request one transactional seed of five exact secondary staging copies. These require successful fresh hardware entropy draws with no deterministic fallback. No guest-visible entropy request, cookie log, source mutation, or live map is involved. Application of the cookies is all-or-nothing. Discard and clear all private copies at teardown, including on an error path.
* The kernel-owned object is heap-sized; do not put it on the interrupt stack. On any failure, reject and dispose of the object and all unpublished copies. A subsequent process needs a new object and new entropy.

## Before the first instruction

1. Recheck exact source identities, all PE plans and disjoint ranges. Finish the real normal and delayed provider graph, including typed data vs code, versioned API sets, callback order, process/thread parameter images, static TLS, allocator ownership, and all directory conflicts. Missing APIs cannot be replaced by success stubs.
2. Enforce the full loader policy for dynamic function overrides, exception-handler continuations, suppression, and compatible CPU state. The metadata inspector deliberately does not implement these operations. Never admit a selected fallback without real platform semantics.
3. Install genuine process-bound guard check and dispatch handlers in fresh staging, with the pointer slots read-only to the guest. Keep the candidate index private and immutable, admit only exact process-local validated targets and independently proven provider entries, and deny stale or unresolved targets. A runtime branch must additionally validate the current sealed VM and actual RX, never writable, mapping. Preserve the Win64 calling convention and all original call arguments; invalid destinations must terminate the process, never return a dummy success.
4. Only after every mandatory gate passes, publish a private W^X address space with non-executable data, immutable IAT and guard slots, guarded stack, initialized GS/TEB and the expected return path. Invoke required callbacks and DLL lifecycle at user privilege through the same bounded guest gate as the EXE, with reverse-order rollback on failure. Do not call a PE function from the host or kernel.
5. The current evidence stops *before* publication. Neither candidate counts nor cookie readiness nor a valid PE entry address show that Firefox has run.

## Reproduction on a source tree with the M9 kernel and BearSSL

Use an independently verified directory of the five files. These scripts only read the binaries as data, and fail if any digest differs.

    sh compat/firefox/check_guard.sh "$VERIFIED_CLOSURE"
    sh compat/firefox/check_crt_guard.sh "$VERIFIED_CLOSURE"
    sh compat/firefox/check_five.sh "$VERIFIED_CLOSURE"

Reference specifications:
* https://learn.microsoft.com/en-us/windows/win32/secbp/pe-metadata
* https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-image_load_config_directory64
* https://github.com/microsoft/win32metadata/blob/main/generation/WinSDK/RecompiledIdlHeaders/um/winnt.h
* https://learn.microsoft.com/en-us/cpp/c-runtime-library/reference/security-init-cookie
* https://www.intel.com/content/www/us/en/developer/articles/guide/intel-digital-random-number-generator-drng-software-implementation-guide.html
