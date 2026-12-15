# KamenOS x64 guest DLL search

The launch profile supplies three ordinary KERNEL32 exports: SetDefaultDllDirectories, SetDllDirectoryW (firefox.exe) and AreFileApisANSI (msvcp140.dll). This is dynamic name selection inside a fixed, already staged module graph. No host paths, directories, new DLLs, aliases, mitigation changes, process privileges or executable mappings are introduced.

* Opt-in occurs at namespace setup before link or VM seal. Other DLL diagnostics and profiles retain the original behavior. Import admission is by exact library, name and verified guest thunk. All dynamic loads use the production DLL service, not a second registry.
* The only searchable roots are the trusted main module's directory and virtual kernel32's directory. Existing modules have unique basenames. Ordinary loads use defaults; explicit LoadLibraryEx flags select a single-call scope instead. A fully qualified path without search flags must exactly match a registered module under an eligible root. Static dependencies are already fixed, so these operations never relink or redirect them. Names outside the staged graph still fail.
* SetDefaultDllDirectories accepts application, system, user and default directory bits. It rejects zero, non-search bits and attempts to remove configured scopes. SetDllDirectoryW accepts only those two predeclared absolute directories, case-insensitively, with an optional trailing separator. A NULL or empty user directory removes that entry. Neither operation ever restores ambient filesystem access. Directory traversal, network paths and new paths are unsupported. This profile has no AddDllDirectory.
* The file API profile uses ANSI, not OEM; its underlying narrow path support remains the unambiguous ASCII subset of Windows-1252.
* This policy has no effect on a guest that has not entered runtime. In particular a successful ABI test is not a Firefox launch or proof of rendering.

From source root, using the five prepared, signed-release verified input images:

```sh
python3 -B compat/firefox/tests/check_search.py /path/to/verified-closure
python3 -B compat/firefox/tests/check_search.py /path/to/verified-closure --no-sanitize
```

The test hashes the inputs, checks the 806 normal import sites, hashes the project's existing arith.dll fixture and exercises dynamic module selection and refcounts on a sealed guest-memory harness. The inert fixture is staged but never executed. No Mozilla files are copied.

References: [SetDefaultDllDirectories](https://learn.microsoft.com/windows/win32/api/libloaderapi/nf-libloaderapi-setdefaultdlldirectories), [SetDllDirectoryW](https://learn.microsoft.com/windows/win32/api/winbase/nf-winbase-setdlldirectoryw), [LoadLibraryExW](https://learn.microsoft.com/windows/win32/api/libloaderapi/nf-libloaderapi-loadlibraryexw), [AreFileApisANSI](https://learn.microsoft.com/windows/win32/api/fileapi/nf-fileapi-arefileapisansi).
