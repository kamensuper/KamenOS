# Reproduce the Firefox dependency inventory

**This is an offline host inspection, not a way to run Firefox.** It does not
use the host's Firefox installation or profile. It is not part of the boot
image. Do not copy the installer or the extracted files into a distribution.
The selected specimen matches [NovaOS's pinned reference](https://github.com/dean-plude/NovaOS/blob/4e24ec950fa354b0eece801954601df8639c8a5a/tools/bundle_firefox.py):
Mozilla Firefox 157.0 win64 en-US, BuildID 20260924084938, **not** a
recommendation to install an older browser.

## Reproduce from an independent release copy

Start at the KamenOS source root. The optional download below uses Mozilla's
[versioned archive](https://archive.mozilla.org/pub/firefox/releases/157.0/),
never a mutable "latest" URL. The Python script itself makes no downloads.
It requires Python 3 and, for the installer mode, 7z or 7zz. Allow 500 MiB
of temporary storage. Use a private, unshared directory. Nothing from the
installer is executed.

```sh
mkdir -p build/ff-inspect
curl --fail --show-error --location --proto '=https' --proto-redir '=https' \
  'https://archive.mozilla.org/pub/firefox/releases/157.0/win64/en-US/Firefox%20Setup%20157.0.exe' \
  -o build/ff-inspect/installer.exe
python3 -B compat/tests/firefox_imports.py --installer build/ff-inspect/installer.exe \
  > build/ff-inspect/report.json
```

The script pins the installer SHA-512 first, **before** temporary extraction.
For an already extracted unmodified tree, pass `--core /path/to/core` instead.
In either case it verifies all 73 files by hashing the UTF-8 manifest of
lowercase SHA-256, two spaces, forward-slash relative name and LF, in relative
name order. A different or additional file, or any symlink, fails the gate.
Use `--full` to include each file's hash and the per-image import/export tables
in the JSON. Exit 0 means the **inventory** completed, not a launch.

Reference hashes:

- Installer SHA-512 from Mozilla's [SHA512SUMS](https://archive.mozilla.org/pub/firefox/releases/157.0/SHA512SUMS):
  `8b3517df9d9e55a00aca4aa04023558030c8c8704d8aa0bd684607c19c49302ed778ee9d34d4b6e7fba3e6854df5c006bcec79c2ab8c024dc1cda8c36c85204a`
- Extracted manifest: `5f6e702d9a7ae48277aa3b39d050768913a9903e7f39f0c387e88fea07133816`
- firefox.exe: `6a6175344a8cb4215d3c5202f718531adc0c13828e36f47a13a934cee61c0c7b`
- xul.dll: `f03eff796427769e02711488eae56fb7fd45a82f408ac84ef013ff79f9f19a17`

For this measurement, the release's `SHA512SUMS.asc` was verified against
`SHA512SUMS` using GnuPG with the release's `KEY` in a temporary keyring.
The valid signature used subkey `827E658608679618CD349F93678E455D76767AA3`
of [Mozilla's published primary key](https://blog.mozilla.org/security/2023/05/11/updated-gpg-key-for-signing-firefox-releases/)
`14F26682D0916CDD81E37B6D61B7B526D98F0353`. The offline script compares
the resulting fixed digest; it does not fetch or establish trust in a new key.

## What was measured

| Static scope | External DLL/API-set names | Unique external (module, import) pairs |
|---|---:|---:|
| firefox.exe and its normal local dependencies | 46 | 492 |
| firefox.exe and xul.dll as explicit roots, normal local dependencies | 60 | 1,043 |
| Same two roots, including delay tables | 95 | 1,610 |

The loader must also handle dependencies inside the bundle. The second row
visits nine images and references 1,102 distinct imports whose matching
exports are in local DLLs. A matching export is not an initialized module.
Both main images carry thread-local storage, load configuration, relocation,
exception and delay-import directories. The launcher alone has 324 normal
entries and 78 delay entries; xul.dll has 1,798 and 535 respectively.

The table preserves raw ordinals (e.g. `#14`) and folds module, not symbol,
case. API-set aliases can refer to the same implementation. Delay imports
might never be called. Fully dynamic module/symbol lookups, behavioral
requirements and unvisited helpers are outside each row's scope. **These are
not counts of missing functions or percentages complete.** The console
probe's narrow import-name overlap is not ABI compatibility. The report
covers all 46 AMD64 images in full mode, not the two x86 installer helpers.

The measurements were cross-checked against pefile 2024.8.26 with normal,
delay and export directories parsed, preserving `import_by_ordinal`.
Across all 46 images, 8,438 normal and 805 delay entries agreed, as did
the export keys. See [Microsoft's PE specification](https://learn.microsoft.com/windows/win32/debug/pe-format)
and [Mozilla's distribution policy](https://www.mozilla.org/en-US/foundation/trademarks/distribution-policy/).

The browser acceptance test remains separate: an unchanged Windows Firefox
process in KamenOS, actual Gecko paint of a known local document, then
trusted typed input, a click and a visible repaint in that same window.
Neither this script nor the console probes constitute that evidence.
