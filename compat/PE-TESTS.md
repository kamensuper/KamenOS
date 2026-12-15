# KamenOS AMD64 PE32+ tests

**Host result, not a browser launch.** The same C planner used by KamenOS
staged all 46 AMD64 EXE/DLL files in Mozilla Firefox 157.0 for Windows x64
(en-US) as non-executable data, one file at a time. None passed the
standalone process-start gate. No Mozilla code ran. Guest execution uses
only the separate, project-owned probes in [fixtures](fixtures/).

## Reproduce the self-contained tests

From the repository root on x86-64 Linux, with Python 3, GCC and GNU binutils:

```sh
python3 -B compat/fixtures/generate.py --out build/kwin-fixtures
gcc -std=c11 -O2 -Wall -Wextra -Werror -Ikernel -Ibuild/kwin-fixtures \
  compat/tests/pe.c kernel/kwin_pe.c -o build/kwin-pe-test
./build/kwin-pe-test
```

The test checks the marker, fault and console fixture layouts; zero-fill and
gaps; import gating; rebasing both above and below the linker's preferred
base; truncated prefixes; overlapping sections; invalid entry points and
permissions; and rejection of unsupported or inconsistent fixups. These
are unit assertions, not a count of Windows functions implemented.

## Optional Firefox corpus

Use an unmodified, verified copy of Mozilla's
[Windows 64-bit en-US installer](https://archive.mozilla.org/pub/firefox/releases/157.0/win64/en-US/Firefox%20Setup%20157.0.exe).
The file used here matched the single corresponding line in Mozilla's
[SHA512SUMS](https://archive.mozilla.org/pub/firefox/releases/157.0/SHA512SUMS):

```text
8b3517df9d9e55a00aca4aa04023558030c8c8704d8aa0bd684607c19c49302ed778ee9d34d4b6e7fba3e6854df5c006bcec79c2ab8c024dc1cda8c36c85204a
```

Unpack with 7-Zip, **without running the installer**, into a fresh directory.
Set CORE to the extracted core directory. No browser binaries are included
with the tests. This part takes several hundred MiB of host memory.

```sh
export CORE=./extracted/core
python3 - <<'PY'
from pathlib import Path
import os, re, subprocess

root = Path(os.environ["CORE"])
test = Path("build/kwin-pe-test").resolve()
x86 = {"maintenanceservice_installer.exe", "uninstall/helper.exe"}
files = {p.relative_to(root).as_posix() for p in root.rglob("*")
         if p.is_file() and p.suffix.lower() in {".exe", ".dll"}}
if len(files) != 48 or not x86 <= files:
    raise SystemExit("Unexpected corpus; check release, language and extraction")
for name in sorted(x86):
    r = subprocess.run([test, name], cwd=root, capture_output=True, text=True)
    if r.returncode != 1 or "not an AMD64 PE32+ application" not in r.stderr:
        raise SystemExit("Expected x86 rejection: " + name)
report = subprocess.check_output([test, *sorted(files - x86)], cwd=root, text=True)
print(report, end="")
rows = re.findall(r"(\d+) sections, (\d+) image bytes, (\d+) DIR64, "
                  r"startup gate \(binding allowed\): unsupported startup requirements", report)
totals = tuple(sum(map(int, col)) for col in zip(*rows))
if len(rows) != 46 or totals != (322, 262070272, 606001):
    raise SystemExit("Unexpected AMD64 result")
print("AMD64 files:", len(rows), "sections, image bytes, DIR64:", totals)
PY
```

| File | Sections | Image bytes | DIR64 fixups checked |
|---|---:|---:|---:|
| firefox.exe | 8 | 1,089,536 | 561 |
| mozglue.dll | 7 | 757,760 | 644 |
| xul.dll | 11 | 178,204,672 | 445,864 |
| nss3.dll | 6 | 3,047,424 | 5,045 |
| **All 11 AMD64 EXEs + 35 AMD64 DLLs** | **322** | **262,070,272** | **606,001** |

The test requests a different logical base (+256 MiB), reverses every DIR64
adjustment in the test copy, compares headers and file-backed section bytes
with the originals, and checks that all gaps and uninitialized bytes are zero.
The two additional 32-bit installer helpers are out of scope and rejected.
The same AMD64 corpus also passed with GCC using
`-O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer`
in place of `-O2`, with `ASAN_OPTIONS=detect_leaks=0`. This was not a leak test.

## Interpretation

The [planner](../kernel/kwin_pe.c) supports a bounded subset of Microsoft's
[PE format](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format):
AMD64, PE32+, 4 KiB section alignment, at most 96 sections and 512 MiB per
file/image, contiguous file-backed directories, and ordered non-overlapping
DIR64 records with ABSOLUTE padding. The certificate directory is a file
offset and is not mapped as code. Bounds checks are not signature verification.

These totals do **not** imply resolved imports, DLL initialization, a Windows
thread environment, graphics, networking, or a runnable browser. Even with
binding permitted, firefox.exe declares unsupported startup requirements
including TLS, load configuration and delay imports. DLLs are not standalone
processes. The kernel's trusted diagnostic imposes its own smaller guest
budget and never accepts arbitrary files from this host test.
