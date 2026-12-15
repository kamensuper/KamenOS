# Dynamic services for the authenticated Firefox 157.0 launcher

This opt-in path is **instead of** the four-DLL-only WINMM sidecar, not an
entry grant. Build `kwin_ff_late.c` and `kwin_ff_folders.c` against the
previous WINMM headers, active CRT providers, private scratch, registry,
primary token, window-object and COM providers. No signature bypass, PE code
change, IAT write, permission promotion, search fallback or host lookup.

1. With the normal five-image audit, active services and scratch enabled,
   keep the original EXE and mozglue stages immutable. Before link and seal,
   call `kwin_ff_late_prepare` with that pair and a single private provider set.
   Ordinary module positions 0–6 are firefox, kernel32, VR, VR1, MSVCP,
   mozglue and ntdll. The extra 4 KiB RO identities are WINMM 0x4e130000,
   ADVAPI32 0x4e134000, USER32 0x4e135000, OLE32 0x4e136000, SHELL32 0x4e137000.
   Each holds the ASCII NUL-terminated private System32 path; these are
   builtin handles, not Windows PE images.
2. Keep the actual graph as the owner of all loader reference counts.
   Leave the existing search and initialization policy in force. An
   isolated registry view for genuine GetProcAddress calls to these five
   handles may use `kwin_ff_late_service` with the sidecar as context.
   After the real call, pass the **saved original frame** and returned RAX to
   `kwin_ff_late_observe`. Only the exact immutable imported name, matching
   original image, held module and real provider earn a pending grant.
3. Validate after seal and each boundary using `kwin_ff_late_validate`.
   `kwin_ff_late_permits` also requires the compiler's own guest-side IAT
   publication and checked caller image. `kwin_ff_late_call` passes the
   actual INT 80h frame to the exact provider. Keep all existing active
   process, CFG, origin, thread, stack and heap/exit checks. Never reinterpret
   a failed observation or dispatch as a success or a second dispatch.
   Release the sidecar before disposing of scratch or provider objects.
4. Supported subsets use the existing registry, primary token, station/
   desktop queries, apartment state, and timer providers. When built with
   KWIN_FF_GUI_ENABLED, a bound post-WM startup UI may also resolve its exact
   PeekMessageW and DefWindowProcW services. The default tests are non-GUI.
   The rest remain authentic missing module or procedure outcomes. There
   is no COM activation server and no grant to alter security or identity.

## Current profile paths

SHGetKnownFolderPath, SHGetFolderPathW and CoTaskMemFree resolve only the
real private profile, roaming and local AppData directories. The current
private per-process mount must be live. Current and default paths coincide;
no caller token impersonation or arbitrary filesystem substitution occurs.
The known-folder calls return UTF-16 paths without trailing backslashes.
A 32 KiB RW/NX private COM arena at 0x4e140000 stores up to 256 simultaneous
owned results. Freeing NULL is harmless; a foreign, interior or already freed
address cannot be released. The legacy call uses its actual fifth argument.

## Reproduction and limits

Run `sh compat/firefox/test_ff_folders.sh /path/to/verified-closure` and
`sh compat/firefox/test_ff_late.sh /path/to/verified-closure`. The latter
re-checks all five source digests, the exact two pristine stages, 13 directory
tables and all 105 original delay cells. The host test models compiler stores
only on the private RW/NX pages so it can isolate the dynamic ABI. Of 105
delay slots, 28 typed services resolve and 77 remain unimplemented; 18
backend calls are exercised, including COM, token, registry, USER32 objects,
known folders and timestamps. The separate folder test writes/reads/removes
real ephemeral scratch data. Neither test executes a PE instruction or
constitutes proof that Firefox has started.

Microsoft documentation: [delay loading](https://learn.microsoft.com/en-us/cpp/build/reference/linker-support-for-delay-loaded-dlls),
[known folder IDs](https://learn.microsoft.com/en-us/windows/win32/shell/knownfolderid),
[SHGetKnownFolderPath](https://learn.microsoft.com/en-us/windows/win32/api/shlobj_core/nf-shlobj_core-shgetknownfolderpath),
[SHGetFolderPathW](https://learn.microsoft.com/en-us/windows/win32/api/shlobj_core/nf-shlobj_core-shgetfolderpathw),
[CoTaskMemFree](https://learn.microsoft.com/en-us/windows/win32/api/combaseapi/nf-combaseapi-cotaskmemfree).
