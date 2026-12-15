# KamenOS x64 private registry (Firefox launcher profile)

Scope: six ordinary API-set imports of mozglue.dll in the pinned Firefox 157 en-US x64 release closure. This is a bounded guest implementation, not a Windows registry connection or evidence that Firefox has started.

* RegCreateKeyExW and RegOpenKeyExW resolve relative, case-insensitive paths. RegCloseKey invalidates the process-local handle, which is not reused in this lifetime. Paths can have up to 32 levels, 255 UTF-16 units per segment, and 1,023 total units per request. Names support the narrow Latin/Cyrillic, single-unit case profile in the NT string layer. Values have 255-unit names including support for the unnamed value. String and binary **data** are not case folded.
* HKCU is the only mutable tree. HKCR, HKLM, HKU and HKCC are read-only empty roots. There are no virtual browser preferences or host-machine settings. No value influences loading, policy, permissions, browser sandboxing or routing in KamenOS. The guest launch itself can read its own saved values for the rest of that session.
* Rights are attenuated through dynamic handles. A read-only parent cannot be used to mint a writable child. This is intentionally stricter than native security-descriptor inheritance. No custom descriptors, links, backup/restore privilege, WOW64 32-bit view or ACL editing. The default and explicit 64-bit view share one store. Both supported creation modes last only for this process: no persistent, cross-launch or host hives.
* RegSetValueExW allows REG_NONE, REG_BINARY, REG_DWORD, REG_QWORD, REG_SZ, REG_MULTI_SZ and REG_EXPAND_SZ. RegQueryValueExW retrieves the raw bytes. RegGetValueW adds required terminators, applies type filters and can expand against the private mutable environment. It supports RRF_NOEXPAND and RRF_ZEROONFAILURE on validated, non-overlapping outputs within the service quota. There is no host environment fallback. Invalid, aliased or excessive output ranges are rejected before writes.
* Maxima: 90 dynamic keys, 128 values, 48 simultaneous dynamic handles, 64 KiB per value including at most 64 KiB for expanded output, 256 KiB combined payload. At most four extra bytes per value are reserved for synthesized wide terminators. Failure leaves the previous value intact. VM disposal releases all store allocations. No personal data or executable payloads are supplied.
* LSTATUS is returned directly, leaving TEB last-error state unchanged. Unsupported names, modes and types are not silently accepted.

Use the same prepared, signed-release verified five images as the launch tests:

```sh
python3 -B compat/firefox/tests/check_registry.py /path/to/verified-closure
python3 -B compat/firefox/tests/check_registry.py /path/to/verified-closure --no-sanitize
```

These host-side ABI tests verify the prepared input hashes, inspect all 806 normal import sites, check exact bindings and exercise the real production services with sealed guest page checks. A successful test is not a browser launch.

API reference: [RegCreateKeyExW](https://learn.microsoft.com/windows/win32/api/winreg/nf-winreg-regcreatekeyexw), [RegOpenKeyExW](https://learn.microsoft.com/windows/win32/api/winreg/nf-winreg-regopenkeyexw), [RegCloseKey](https://learn.microsoft.com/windows/win32/api/winreg/nf-winreg-regclosekey), [RegSetValueExW](https://learn.microsoft.com/windows/win32/api/winreg/nf-winreg-regsetvalueexw), [RegQueryValueExW](https://learn.microsoft.com/windows/win32/api/winreg/nf-winreg-regqueryvalueexw), [RegGetValueW](https://learn.microsoft.com/windows/win32/api/winreg/nf-winreg-reggetvaluew).
