KamenOS | Firefox Win64 | M18-Firefox-Main

Status: For the first time, verified Firefox.exe itself passed through
both original TLS callbacks, the startup routine at 0x14003aeb0 and the
call to Mozilla's application main at 0x140020e40 inside KamenOS user
mode. It stopped before opening a browser window. No Gecko page, live
session or working browser is claimed. This is a startup checkpoint.

WHAT CHANGED
The separate, opt-in executable profile admits all five unmodified files
from Firefox 157.0 win64 en-US, verified against Mozilla's signed release.
The private loader compares two independent sets of all 806 address-table
bindings, initializes three Microsoft runtimes and Mozilla's mozglue.dll,
runs the executable callbacks, and invokes the executable's authenticated
entry point. All execution is guest-only. No host Windows process or Wine.
The command line requests offline mode, no remote reuse, and about:blank.

EVIDENCE
Four executable boots and four pre-entry audit boots under QEMU: BIOS
and UEFI, with entropy supplied and then withheld to check rejection.
Each positive executable boot ran in CPL3 and reached Mozilla application
main with argc=4. It resolved seven delayed symbols. Resolution does not imply a successful call: the folder query returned E_NOTIMPL. The
237th trap from the EXE invocation was a controlled stop at the Windows
architecture query IsWow64Process (0x3c5). No fabricated result was
returned. The browser never became usable. The OS reclaimed the private
process, then continued to its normal desktop. Entropy-off admitted no
PE. The replay tools rejected 152 altered executable records and
266 altered pre-entry records across the eight boots.

The CPU proof uses original signed-image addresses and bytes, registers,
stack and call order. It is intentionally strict. Some QEMU runs repeat a
block with identical CPU state at a call boundary. If the checker cannot
distinguish that from duplicate evidence, it rejects the run. Keep the
failed logs and rerun into a fresh output directory. Successful replays
are evidence for those boots, not a general stability guarantee.

SCHEDULED-PROVIDER IMPORT AUDIT  (not percent browser completion)
Module                  Code  Data  Prov  Miss   First missing
firefox.exe               86     2   233     3  kernel32.dll!CreateProcessW
mozglue.dll               45     4   186     0  none
msvcp140.dll              18     0   167     0  none
vcruntime140.dll           0     0    35     0  none
vcruntime140_1.dll         5     0    22     0  none

The generic scheduled bank intentionally leaves THREE operations
unavailable. The EXE-only admission policy supplies explicit refusals:
CreateProcessW is blocked in this no-child process, and remote writes and
remote thread creation are never permitted. They are NOT usable APIs.
The complete binding audit is 154 local code references, 6 local data,
643 provider candidates and 3 restricted policy endpoints. A candidate
does not guarantee that all arguments or features are supported.
No external process privileges, VM policy changes or browser sandbox
exceptions are granted.

DEFAULT NEGATIVE PROFILE (without the opt-in thread and pool services)
Module                  Code  Data  Prov  Miss   First missing
firefox.exe               86     2   229     7  kernel32.dll!CreateProcessW
mozglue.dll               45     4   180     6  api-ms-win-core-processthreads-l1-1-0.dll!CreateThread
msvcp140.dll              18     0   154    13  api-ms-win-crt-runtime-l1-1-0.dll!_endthreadex
vcruntime140.dll           0     0    35     0  none
vcruntime140_1.dll         5     0    22     0  none

806 ordinary references including 26 unresolved. The 105 delayed
references are not counted as ordinary. XUL has not been admitted.
The default audit still stops before entry. No policy relaxation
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
  exe      b75743f8bf6d7a834923c3a4acee77ad19ef2d4660a3ad7fd4000cd915b7322a
  closure  003f803a3663d4e8b0d7425c78906d87b1a5b399e2a27a38fd0304f78e0d16ba
Timestamps can change the ISO; compilers and font versions may change the kernel.
The recorded evidence includes serial logs, exact trace hashes, verified
module-relative CPU locations and per-boot reports. Activation traces may
contain transient process secrets and excerpts of third-party code. Raw
activation traces, screenshots, firmware and vendor binaries are excluded;
regenerate those locally with reproduce.sh. The pre-entry traces contain
only the independent KamenOS calibration and negative controls. Checksums
prove internal consistency, not remote attestation. Earlier notes under
source/ describe previous snapshots. This README describes this milestone.
