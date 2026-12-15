# Firefox 157.0 Win64: offline QEMU evidence

**No window or local page is demonstrated by M18 or the supplied M19-Launcher-Route
package.** A passing archived report, a passing isolated launcher check and a
passing browser test are not interchangeable. No test here downloads an input,
patches a PE, changes the boot defaults or grants a denied service.

## Host checks

From the checkout root, Python 3.9+:

~~~sh
d=compat/m19-sidecar/acceptance
python3 -B -m unittest discover -s "$d" -p 'test_*.py'
python3 -B "$d/archive.py"
python3 -B "$d/archive.py" --route "$M19_PACKAGE"
python3 -B "$d/replay_controls.py"
python3 -B "$d/replay_controls.py" --route "$M19_PACKAGE" --repo "$M19_PACKAGE/source"
~~~

The first command uses host-only controls (invented state dictionaries and
RGB byte arrays, **not guest evidence**). The next two verify the pinned
manifest and 13 EXE evidence files in, respectively, the M18 checkout
(a27f3a930d1dd6ef671d34c9a9d37f27dd81d4bb) and the separately supplied M19
ZIP, extracted at M19_PACKAGE. They do **not** replay CPU traces or boot.
Do not use the M18 standalone ZIP staging layout for the branch root.
The final two commands call each original serial oracle on all four
archived EXE transcripts and four altered in-memory copies. They verify
the new fail-closed diagnostic without reading or replaying raw CPU records.

## Live replay

Use the trusted, matching source tree and EXE ISO. Linux x86-64, Python 3,
GnuPG, 7zz, QEMU x86-64 TCG (tested 10.0.13), matching OVMF code/vars,
and normal KamenOS build prerequisites are required. RELEASE holds the
already acquired Mozilla KEY, SHA512SUMS, SHA512SUMS.asc and installer.exe.
An optional core/ must match the pinned 73 files. The release signature is
OpenPGP over the Mozilla checksums, **not** a new Authenticode validation.
Use fresh private work directories outside Git and keep the originals local.

For M19-Launcher-Route, with BASE the original M18 checkout providing the
matching limine/ and vendor/ inputs, and absolute paths throughout:

~~~sh
set -eu
umask 077
d="$BASE/compat/m19-sidecar/acceptance"
work=$(mktemp -d)
python3 -B "$M19_PACKAGE/stage.py" --base "$BASE" --out "$work/source"
repo="$work/source"
profile=route
~~~

For M18 instead use profile=m18 and repo pointing at a **private build
copy** of the exact branch (including the matching vendor/ and limine/),
not the shared checkout. The following commands are common to both.
Do not point --repo at unreviewed sources: the matching Python oracles run
on the host. If needed, set OVMF_CODE and OVMF_VARS to matching templates.

~~~sh
make -s -C "$repo/limine"
python3 -B "$repo/compat/firefox-acceptance/prepare.py" \
  --release "$RELEASE" --output "$work/inputs" --launcher-closure
make -s -C "$repo" -j3 kwin-firefox-exe-iso \
  FF_RELEASE="$RELEASE" FF_INPUTS="$work/inputs"
iso="$repo/build/kamenos-win64-exe.iso"
sha256sum "$iso" "$repo/build/kamenos.elf"
rc=0
python3 -B "$d/check.py" --repo "$repo" --profile "$profile" \
  --iso "$iso" --release "$RELEASE" --inputs "$work/inputs" \
  --entropy both --out "$work/check" || rc=$?
test "$rc" = 3
~~~

Exit 2 = blocked or invalid evidence; 3 = verified partial/negative only;
**0 is reserved for a real interactive local page** on every selected boot.
The default is both firmware types, entropy on. To isolate one failure, use
--firmware bios or --firmware uefi with --entropy on or --entropy off and a
fresh --out directory. Null means not established. Only claim achievements
for a verified row. BIOS and UEFI reports have distinct names. Compare the
ISO digest between rows; rebuilding may change the ISO even for the same ELF.

The EXE runner calls the upstream identity-only branch of boot_exe.capture,
uses the matching in_asm,cpu,nochain filter, then invokes the original
serial, PE, trace and mutation oracles directly. It does **not** run
boot_guest.perform or substitute images for its mandatory desktop photos.
An independent QMP child, read-only ISO, no NIC, one q35 vCPU, 512 MiB RAM,
scratch-only OVMF vars and terminal poweroff replace the screenshot driver.
The private temporary logs are discarded; reports keep digests, not guest
registers or signed instructions. Never commit the release, raw logs or ISO.

| Opt-in launcher profile | BIOS + UEFI with RDRAND | Without RDRAND |
| --- | --- | --- |
| M18 archive | main, 237 transitions; IsWow64Process (0x3c5) | no PE |
| Supplied M19, archive **and fresh QEMU** | main, 608 transitions; GetProcAddress (0x242) resolving mozglue's shell32!SHGetKnownFolderPath | no PE |

The first fresh M19 replay matched the provided kernel SHA-256
0ac4721aa1953f749ba54411caa8b159bb82d7e04b0c3ed95b99515bd323da5e.
BIOS/UEFI each rejected 88 altered records on and 10 off. Both original
launcher builds end before XUL, a Firefox window, or a page. A newer
checkpoint cannot be inferred from these numbers.

A subsequent integration rerun rejected one UEFI entropy-on transcript;
a fresh run on the identical ISO with the unchanged checker passed.
The cause is **unknown**. Preserve both outcomes. The subsequent diagnostic
adds a first mismatch row and fixed labels for future failures, not raw
lines, values, registers or an override. The original oracle still rejects
the run. These diagnostic changes have host replay coverage, not another
live four-boot result.

After the exact archived M19 ELF has been rebuilt, this optional host-only
control checks that the real launch-only image fails Gecko preflight.
It requires the original pinned core/xul.dll staged under RELEASE and uses
a test-only filter address, not an actual or proposed mapping:

~~~sh
python3 -B "$d/replay_controls.py" --route "$M19_PACKAGE" --repo "$repo" \
  --launcher-iso "$iso" --release "$RELEASE" --inputs "$work/inputs"
~~~

## Future Gecko build: separate positive gate, not a loader

This path is **host-control tested, not demonstrated end-to-end**. It needs
the main team's opt-in KamenOS build, which does not exist in either launcher
checkpoint. Do not pass an old ISO, diagnostic app or ad-hoc loader. Required:

1. Same verified five-image closure in page-aligned R-- kernel segments;
   one authentic XUL payload from the pinned release, either also R-- or
   the exact /BOOT/XUL.DLL ISO extent. The supplied relocation base must be
   owner-confirmed; the preferred 0x180000000 overlaps mozglue. No inferred
   mapping just because the bytes exist.
2. Same primary CPL3 ABI, KamenOS protection/smoke checks and normal launcher
   invocation. The gate checks ordered TCG bytes and CPU states in one CR3:
   signed EXE startup and main call/return from its first service;
   DLL_PROCESS_ATTACH at XUL RVA 0x2d67dd0, then its conditional fallthrough
   and direct call with the expected stack changes; and separately entry
   and post-state at XRE_GetBootstrap (0x1970e70). A before-state at matching
   code only establishes the entry mapping; it is not execution or a proof
   of all image pages. XUL entry is not successful initialization.
3. For window proof, the owner must identify the actual signed XUL browser
   WndProc RVA. The profile checks a function start, CreateWindowExW and
   non-cancelled WM_NCCREATE/WM_CREATE callbacks through the native return
   gate, a matching HWND, show, size and successful BeginPaint/EndPaint
   for WM_PAINT. A title, bitmap, hidden window or desktop does not qualify.
   This initial narrow path expects the current KamenOS callback ABI and
   one qualifying window; other routes require review, not looser checks.
4. For page proof, before building the opt-in ISO create a new local file in
   an isolated staging copy with the main team's approval:

~~~sh
python3 -B "$d/page.py" "$work/m19.html"
~~~

The build owner places those exact bytes at /usr/share/kwin/m19.html in
FalsFS and requests that mapped local **file:** URL in real Firefox at
100% zoom. This test never changes the loader, edits the ISO or edits a
profile. The input file is one block and uses no network resources. Then:

~~~sh
python3 -B "$d/check.py" --profile gecko --repo "$GECKO_SOURCE" \
  --iso "$GECKO_ISO" --release "$RELEASE" --inputs "$work/inputs" \
  --xul "$RELEASE/core/xul.dll" --xul-base "$XUL_BASE" \
  --wndproc-rva "$BROWSER_PROC_RVA" --page --out "$work/positive"
~~~

For code only omit --wndproc-rva and --page. For window only omit --page.
No framebuffer request is made in those modes. With --page, the runner uses
Linux memfd and Pillow for private in-memory checks **only after** the live
signed-window proof. It requires the exact seeded grid, eight fresh typed
keys, real key callbacks and repaint on the same window, the changed grid
at the same location, window close and clean KamenOS keyboard shutdown.
Only after those checks can a final PNG be written. This future path is
deliberately conservative; different mapping layouts, process models,
graphics paths or CPU traces can need a new independently verified profile.
It is local test evidence, not remote attestation.
