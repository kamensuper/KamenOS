# Firefox 157 x64 delay-loaded ADVAPI32: private HKCU

Opt-in, process-local KamenOS services for two additional delay entries of
the authenticated Firefox 157.0 Windows x64 en-US EXE. No host configuration,
machine registry, per-user persistence, impersonation, or external effects.
No import or code writes. Existing ordinary registry contract stays at 6
names and cannot grant either late-only selector.

* RegDeleteValueW (0x1fa) resolves KEY_SET_VALUE on the existing private
  key, copies and folds UTF-16 before mutation, supports unnamed values, and
  returns LSTATUS directly. Missing and closed keys, inaccessible name
  buffers, rights failures and unsupported folds leave the records untouched.
  On success the private value storage is freed and both byte and count
  quotas are returned; existing key handles continue to refer to the key.
* RegDisablePredefinedCache (0x1fb) drops the actual internal HKCU handle
  association and permanently disables its reuse within this launch.
  Subsequent HKCU lookups resolve the loaded user hive afresh. Its SID
  comes from the fixed KamenOS launch principal; tests reconstruct it via
  GetTokenInformation(TokenUser). HKU\\<guest-SID> is an alias of the same
  private hive, retaining only the read-only HKU access rights. Unknown
  SIDs are not mapped. No identity switching, additional profiles or
  unloaded-hive fallback are advertised.

## Application
Use `patch -p1` on a fresh isolated copy containing the base EXE late
provider (kwin_ff_late.[ch] and tests). Apply 01-registry.patch then exactly
one of 02-base.patch (normal 12-identity base) or 02-ole.patch (if the
separate OLEAUT32 source and opt-in patches have already been applied).
Compile kwin_ff_registry.c and kwin_ff_late.c with the same
`-DKWIN_FF_REGISTRY_LATE_ENABLED` flag. No additional launch module,
identity, executable gate, VM window, or provider pointer is required.
Without this flag both new delay sites remain unresolved.

The optional token-* count patches are solely for the separate
`KWIN_FF_TOKEN_EXTENDED` 15-service implementation. Use only if that code
is already integrated; apply only the one matching your current overlay
set, after applying any registry and/or OLE overlays. They never add a
provider. The count checks fail closed if any expected real address is
missing. Do not select them for normal registry-only verification.

## Tests

    sh compat/firefox/test_ff_reglate.sh
    KWIN_FF_REGISTRY_LATE_ENABLED=1 sh compat/firefox/test_ff_late.sh /path/to/verified-closure
    # After optional OLE overlay only:
    KWIN_FF_AUTOMATION_ENABLED=1 KWIN_FF_REGISTRY_LATE_ENABLED=1 sh compat/firefox/test_ff_late.sh /path/to/verified-closure

The standalone host fixture checks actual cursor-independent value
deletion, handle rights, cache state, quota recovery, fresh-VM isolation,
and malformed frames using the production providers. The combined host
fixture stages five hash-pinned images and verifies the late ABI directory
against mapped permissions. It models helper stores in test RW/NX data
only. These are host tests, not evidence that the EXE called these
services or that the browser started.

Primary contracts:
https://learn.microsoft.com/en-us/windows/win32/api/winreg/nf-winreg-regdeletevaluew
https://learn.microsoft.com/en-us/windows/win32/api/winreg/nf-winreg-regdisablepredefinedcache
