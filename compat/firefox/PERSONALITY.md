# Pinned Windows x64 process personality

Scope: the signed-release SHA512SUMS-verified Firefox 157 en-US x64 *launcher closure* on KamenOS. This is not a native Windows install or assurance that Firefox has started.

The executable manifest declares the Windows 10 supportedOS GUID. This launch profile consistently targets NT 10.0.19045 desktop ABI, platform NT, service pack 0, workstation, no optional suites, PRODUCT_UNDEFINED. The SKU reflects the lack of a Microsoft product. No capability, security policy or loader decision is inferred from this version. The compatibility target does not assert OS feature parity; unsupported operations remain unsupported. Initialization seeds the previously empty PEB quartet and private process snapshot before VM seal, validates both after seal and never trusts guest version bytes for dispatch.

The five entry points implement GetVersionExW (both public record sizes), GetProductInfo, VerifyVersionInfoW, VerSetConditionMask and the CP1252 GetEnvironmentVariableA view of the existing private wide-character environment bank. The latter follows the same printable ASCII key limit and case folding as its W peer and substitutes one '?' for each unsupported Unicode scalar. No host variables are exposed.

Each is allowed by its exact canonical library + name, never ordinal. No new import DLL, guest mapping or executable payload is required. Version comparisons use the documented hierarchical major/minor/service pack tuple plus independent build, suite, platform and product requirements. The single-selector condition builder preserves unrelated fields and ignores invalid selector/condition combinations. Only the supported profile is modeled, not OS emulation for arbitrary manifests or Windows editions.

From the source root, with the prepared five signed-release input images kept outside the tree:

```sh
python3 -B compat/firefox/tests/check_personality.py /path/to/verified-closure
python3 -B compat/firefox/tests/check_personality.py /path/to/verified-closure --no-sanitize
```

These tests verify prepared-file hashes, walk all 806 normal import sites, check five expected bindings and run the actual service code against a sealed test VM. They are host-side ABI tests, not evidence of executing Firefox. The launch matrix separately validates combined ownership and startup.

References: [GetVersionExW](https://learn.microsoft.com/windows/win32/api/sysinfoapi/nf-sysinfoapi-getversionexw), [GetProductInfo](https://learn.microsoft.com/windows/win32/api/sysinfoapi/nf-sysinfoapi-getproductinfo), [VerifyVersionInfoW](https://learn.microsoft.com/windows/win32/api/winbase/nf-winbase-verifyversioninfow), [VerSetConditionMask](https://learn.microsoft.com/windows/win32/api/winnt/nf-winnt-versetconditionmask).
