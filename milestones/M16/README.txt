KamenOS | Firefox Win64 | M16-Three-Runtimes

Status: Three actual Microsoft Windows DLLs from the verified Firefox 157.0
installer entered and exited in KamenOS user mode. No Firefox.exe entry,
Mozilla code, browser window, profile, Gecko page or web access is claimed.

WHAT CHANGED
The C++ runtime MSVCP140.dll now initializes after VCRUNTIME140.dll and
VCRUNTIME140_1.dll. All three execute in one private KamenOS user process;
all six original DllMain calls returned TRUE. The third DLL ran 57 initializer
callbacks and registered 44 exit callbacks. Independent CPU trace checks
match those callbacks to the signed tables and registration sequence.
The original images and installer on disk are never altered or run on host.

EVIDENCE
Four runtime boots and four pre-entry audit boots under QEMU: BIOS and UEFI,
with entropy available and also withheld to check rejection. Each successful
trio trial checked six real DLL entries and returns. In the C++ DLL alone:
357 attach transitions, 133 detach transitions, 98 guard dispatches, 42
tracked heap allocations freed, eight critical sections destroyed. The
loader validated 1,351 DIR64 relocations and 247 exact ordinary imports
(23 direct + 224 system references), read-only tables, guest owner, CFG
and non-executable data. No other PE entered. Entropy-off trials admitted
no signed DLL. The replay checkers rejected 116 altered runtime records
and 266 altered pre-entry records across the eight boots. No protected
execution path is authorized merely by the results of a static audit.

SCHEDULED-PROVIDER IMPORT AUDIT  (not percent browser completion)
Module                  Code  Data  Prov  Miss   First missing
firefox.exe               86     2   232     4  kernel32.dll!CreateProcessW
mozglue.dll               45     4   186     0  none
msvcp140.dll              18     0   167     0  none
vcruntime140.dll           0     0    35     0  none
vcruntime140_1.dll         5     0    22     0  none

Four ordinary EXE references remain unmatched. A candidate is not a
guarantee that every argument or desktop feature is supported. In particular
the scheduled provider bank is private to the opt-in profile, and no
executable or Mozilla DLL is authorized to run in this milestone.

DEFAULT NEGATIVE PROFILE (without the opt-in thread and pool services)
Module                  Code  Data  Prov  Miss   First missing
firefox.exe               86     2   228     8  kernel32.dll!CreateProcessW
mozglue.dll               45     4   180     6  api-ms-win-core-processthreads-l1-1-0.dll!CreateThread
msvcp140.dll              18     0   154    13  api-ms-win-crt-runtime-l1-1-0.dll!_endthreadex
vcruntime140.dll           0     0    35     0  none
vcruntime140_1.dll         5     0    22     0  none

806 ordinary references including 27 unresolved. The 105 delayed
references are not counted as ordinary. XUL has not been admitted.
Activation is separate from the main Firefox process. No policy relaxation
or permission to execute a new module follows from a positive control.

BUILD AND VERIFY
This ZIP contains project sources, not an ISO, Mozilla/Microsoft executables,
Limine binaries, vendor dependencies or older optional lab PE fixtures.
Use the limine/ and vendor/ directories from your Dec 13 KamenOS source tree
or matching Win64 M9 checkout. The staging tool checks exactly the dependency
hashes in manifest.json; it never alters that source tree. No patch stacking.
Use a private working directory. Linux x86-64: bash, GNU make, GCC/binutils,
Python 3 with Pillow, DejaVu fonts, GnuPG, 7zz, xorriso, QEMU x86-64 TCG,
OVMF. Set OVMF_CODE and OVMF_VARS to matching unmodified 4M templates as needed.

  python3 -B stage.py
  python3 -B stage.py --base /path/to/kamenos
  bash reproduce.sh /path/to/kamenos /path/to/release /path/to/new-work

The last command requires a not-yet-existing work directory, and a release
directory containing KEY, SHA512SUMS, SHA512SUMS.asc and installer.exe from
Mozilla's exact pinned release. See source/compat/firefox-acceptance/README.md
for the original URLs and signing fingerprints. No downloads or installation
are performed by reproduce.sh. It verifies inputs, builds two private ISOs
and runs all eight isolated QEMU cases. Keep the ISOs and inputs private.
The build does not attach a physical disk or virtual network. For sources only:
  python3 -B stage.py --base /path/to/kamenos --out /path/to/new-source

Recorded kernel SHA-256:
  trio     330bed909df2015c3f4b1d1c86feae7e489ca5e14b35b40cbb333185220f2148
  closure  a46c51445a1dd76680fa5a05bfca0cfd9ff2a573d63dd054f04c620b05ebe42a
Timestamps can change the ISO; compilers and font versions may change the kernel.
The recorded evidence includes serial logs, exact trace hashes, verified
module-relative CPU locations and per-boot reports. Activation traces may
contain transient process secrets and excerpts of third-party code. Raw
activation traces, screenshots, firmware and vendor binaries are excluded;
regenerate those locally with reproduce.sh. The pre-entry traces contain
only the independent KamenOS calibration and negative controls. Checksums
prove internal consistency, not remote attestation. Earlier notes under
source/ describe previous snapshots. This README describes this milestone.
