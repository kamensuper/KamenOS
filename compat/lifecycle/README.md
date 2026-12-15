# Win64 process attach and detach lab

The lab boots a fixed set of small PE32+ programs inside KamenOS. It does not expose a generic EXE/DLL launcher, install Windows components, or run Firefox. The kernel invokes only reviewed fixtures in a private, sealed, single-thread guest VM.

## What counts as a pass

1. The loader registers **chain.dll before base.dll**, but the import graph puts base.dll first. Both are loaded away from their preferred addresses. The EXE and DLLs contain ordinary MinGW-compiled x64 code and Win32 imports.
2. On static startup, base.dll receives its actual HINSTANCE and a non-NULL reserved argument. It allocates a thread-local slot and stores a pointer to its own data. chain.dll's initializer reads that slot by calling an imported function. It cannot succeed if the dependency was skipped or was initialized in the wrong order.
3. life.exe checks the thread's GS-relative TEB and PEB module list, calls the dependent DLL and its forwarded export, resolves the same export by name, and exits with 42. A single WriteFile byte per verified step produces **BCXcb**: base attach, chain attach, EXE, chain detach, base detach. A FALSE return on detach must be ignored.
4. A separate chain.dll with the same exports returns FALSE on process attach. The EXE must not run. The rejecting DLL and then its dependency receive rollback with a NULL reserved parameter. The exact guest trace is **BRru**. Restarting with a fresh process and the normal binaries must yield **BCXcb** again.
5. The expected serial summary is `KWIN-LIFE: summary pass=3 fail=0`. All 12 initializer/cleanup returns across the three cases must come from the expected CPL3 return site. Each process must finish with zero active dynamic TLS slots.

## Reproduce

From the source root, on a machine configured with the KamenOS toolchain:

    make -C compat/dll check sanitize
    make -C compat/lifecycle check sanitize
    make -C compat/lifecycle rebuild   # optional MinGW-w64 deterministic rebuild
    make -j4 kwin-life-iso
    python3 -B compat/tests/boot_guest.py build/kamenos-win64-life.iso out-bios --cpu qemu64 --protect --checker
    python3 -B compat/dll/tests/check_dll.py out-bios/serial.log
    python3 -B compat/lifecycle/tests/check_life.py out-bios/serial.log

For UEFI use a fresh output directory and pass matching OVMF code and variable-template files with `--ovmf-code` and `--ovmf-vars`. Test with QEMU TCG, no network and no physical disks. The lab-only menu entry is suitable for the terminal/keyboard harness. A combined GUI entry requires its own interaction harness.

The fixture builder uses GCC 14 MinGW-w64 x86-64 POSIX, GNU Binutils 2.44, and MinGW headers 12. It omits the CRT and sets PE timestamps to zero. The client uses the MinGW NtCurrentTeb intrinsic; GCC's minimum-page-size parameter is set to zero for that translation unit because the intrinsic addresses GS:0x30, not a dereference of flat address 0x30. No private guest-side hooks are required. The source and expected binary hashes are under fixtures/. A different compiler may legitimately emit different hashes; never auto-approve changed binaries.

## Contract and limits

The default staging function still rejects nonzero DllMain. Only the lifecycle-aware call opts in. The binder collects edges from named and ordinal imports, including any forwarded targets actually referenced, and rejects cycles instead of guessing an initialization order. It retains the strict pre-registered module list and rejects arbitrary disk paths, implicit searches, TLS directories, delayed or bound imports and unsupported load configuration. Library reference mutation is blocked during callbacks. All initialization and cleanup happens on the same thread, stack and sealed guest address space, with checked VM buffers, a bounded call budget per callback, and W^X mappings. The wrapper is a separate, relocation-free CPL3 page, not a patch to any PE. A guest exception, unexpected return or timeout abandons the VM without calling further guest code. The loader does not yet support thread attach/detach, a general CRT, Windows exceptions, loading new files on demand, or arbitrary DLL unload.

Primary format and API references: [Microsoft PE format](https://learn.microsoft.com/windows/win32/debug/pe-format), [DllMain](https://learn.microsoft.com/windows/win32/dlls/dllmain), [DLL entry point](https://learn.microsoft.com/windows/win32/dlls/dynamic-link-library-entry-point-function).
