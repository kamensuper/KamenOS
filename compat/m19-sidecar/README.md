# M19 sidecar · signed launcher, not a browser demo

**Verified in the previous c002 offline QEMU boots:** unmodified Firefox 157.0 win64
en-US reached launcher main on BIOS and UEFI. No signed xul.dll execution,
Firefox-owned window, local page or screenshot. The User32 and GDI guest
checks below are independent lab programs, not evidence of Firefox running.

This is a source-only overlay on `kamensuper/KamenOS` at
`a27f3a930d1dd6ef671d34c9a9d37f27dd81d4bb` (firefox-m18). Use a clean
sidecar checkout or extract the ZIP at the root of a fresh worktree based
on that commit. Every added path is under `compat/m19-sidecar/`. No edits to
existing files, PE admission, the loader, signed inputs or main branches.
The supplied **M19-Launcher-Route** ZIP is a separate, read-only input:
718 source files match M18, 27 changed and 13 are new. No unpublished
successor branch is assumed.

## c003 handoff · no new guest boots

Parent: `m19-sidecar/c002` at `3af93d918d79239f34e72a515aa8583a0bc78dc5`.
The original guest receipts below are unchanged. No newer NSS checkpoint
was available. Confirm that source/commit and its exact stop before
transferring any conclusion from this older route.

- **Main team, current actionable boundary:** the signed path's second
  folder lookup is not simply a missing shell32 provider. In the new
  [host reproduction](startup/README.md), the MOZ name resolves but
  `kwin_ff_late_observe` rejects it. No MOZ grant is issued. Review the
  dynamic caller and guarded invocation separately from the EXE delay cell.
  Independently, the supplied host profile reports error 2 for the
  dependency list and error 87 for flag 8 even on registered mozglue;
  flag 0 returns that module. These are not observations on a newer build.
- **Imports:** two fresh authenticated inventories verify 645 ordinary
  external gap slots across four DLLs, 535 distinct requests (470 XUL,
  65 additional). This is unrelated to XUL's 535 **delayed** slots.
  Ten new late-only helpers do not close any ordinary gap.
- **Static XUL, not runtime:** a GetDeviceCaps(38) site selects the
  BitBlt bit, conditionally two stretch bits. There are 55 sampled paint
  calls, including 15 GetDC(NULL) setups. None of the sampled
  PeekMessageW literals uses the high queue mask. Keep that change
  optional, not a demonstrated blocker.
- **Combined host checks:** stock, USER32-only, GDI-only and both, on
  M18 and supplied M19, optimized and ASan/UBSan (16 runs). In one
  checked VM the posted wake survived an input peek exactly when the
  USER32 proposal was present. RASTERCAPS changed from 0 to 0x2809 only
  with the GDI proposal. The pixel copy worked in all variants. No
  production source was edited and no combined guest has been booted.
- **Acceptance:** all eight archived EXE transcripts passed, eight
  modified controls failed. The launch-only ISO failed Gecko preflight
  as expected. The new first-mismatch labels are host-tested only; they
  cannot recover the reason for the earlier rejected UEFI run.

## What stopped

| Input | BIOS | UEFI | xul.dll / Firefox window / page |
|---|---|---|---|
| M18 archived EXE, entropy on | 237 transitions | 237 transitions | No / no / no |
| Supplied M19, fresh EXE run, entropy on | 608 | 608 | No / no / no |
| Supplied M19, fresh entropy controls | No PE admitted | No PE admitted | No / no / no |

The current **first hard stop** is `GetProcAddress` (0x242), transition
608 / service 600. Firefox's earlier delayed `SHGetKnownFolderPath` returned
S_OK. A separate **dynamic** request from mozglue.dll for the same shell32
symbol did not return. The child request failed by policy (367) and the
launcher continued. M18's IsWow64Process stop is historical. Keep the
child denial and signed-call checks; the main team owns late binding,
PE admission and the final merge.

The first live four-case run rejected 196 negative controls (88 on and
10 off per firmware). A separate clean rebuild verified three cases, but
UEFI-on was rejected as `unexpected EXE transcript`; the sole retry
against that same ISO and checker passed. **The rejection is unresolved.**
Do not count the rebuild as a clean four-case pass. The original, failed
and retry receipts are kept separately in [integration/results.json](integration/results.json).
These are sanitized observations, not replayable CPU traces. Both builds
matched the supplied kernel SHA-256:
`0ac4721aa1953f749ba54411caa8b159bb82d7e04b0c3ed95b99515bd323da5e`.

## Reproduce the signed route

Linux x86-64, GNU make, GCC 14.2, binutils 2.44, Python 3, Pillow 13.0,
DejaVu Sans/Mono/Serif (regular and bold), GnuPG, 7z or 7zz, xorriso,
QEMU 10.0.13 TCG and matching 4 MiB OVMF code/variable templates.
Export `OVMF_CODE` and `OVMF_VARS` when outside /usr/share/OVMF.
Use absolute paths. Set `M19_PACKAGE` to the extracted main-team archive
(containing stage.py and manifest.json), `RELEASE` to the local directory
with KEY, SHA512SUMS, SHA512SUMS.asc and installer.exe, and `WORK` to a
**new**, private path outside all inputs. For static audits also supply
the matching 73-file `$RELEASE/core`. No downloads are performed.

```sh
d=compat/m19-sidecar
python3 -B "$d/integration/route.py" --route "$M19_PACKAGE" --audit-only
python3 -B "$d/integration/route.py" --route "$M19_PACKAGE" \
  --release "$RELEASE" --work "$WORK" --jobs 3
```

Source audit 0 means only that all inputs match. The full command expects
**exit 3** for the exact isolated launcher stop, not a browser pass;
exit 2 is blocked or failed. The checker uses the original pinned OpenPGP
release checksums, installer, five images, guest command, signed CPU
and mutation checks. It does not claim a new Authenticode validation.
The wrapper requires the reference kernel digest; compiler/font differences
can prevent exact reproduction. Use [acceptance/README.md](acceptance/README.md)
for individual cases and the future Gecko profile. That profile has host
controls only and has **not** passed a positive Gecko guest test.
Do not publish WORK: inputs and VM media stay private.

## Independent host checks

From the same source root, after staging the signed run:

```sh
d=compat/m19-sidecar
export M19_BUNDLE="$M19_PACKAGE"
python3 -B "$d/acceptance/archive.py"
python3 -B "$d/acceptance/archive.py" --route "$M19_PACKAGE"
python3 -B "$d/startup/probe.py" archive
python3 -B "$d/startup/probe.py" archive --m19 "$M19_PACKAGE"
for lane in startup acceptance integration; do
  python3 -B -m unittest discover -s "$d/$lane" -p 'test_*.py' || exit 1
done
python3 -B "$d/startup/signed_path.py" --release "$RELEASE" --inputs "$WORK/inputs"
python3 -B "$d/imports/inventory.py" --self-test
python3 -B "$d/imports/inventory.py" --core "$RELEASE/core" --release "$RELEASE" \
  --source "$M19_PACKAGE/source" > "$WORK/m19-ranked.json"
python3 -B "$d/render/audit.py" "$WORK/inputs" "$RELEASE/core/xul.dll"
python3 -B "$d/window/check.py"
```

The provider census also needs OpenSSL development headers. All 7 startup,
15 acceptance and 5 integration unit tests passed. Host inputs do not
count as guest execution. To reproduce the isolated loader-flag result:

```sh
probe="$PWD/compat/m19-sidecar/startup/load_flags.c"
(
  cd "$M19_PACKAGE/source" || exit 1
  cc -std=c11 -O1 -Wall -Wextra -Werror -Wpedantic -I. -Ikernel -DKWIN_VM_HOST_TEST \
    -fno-pie -no-pie -fsanitize=undefined -fno-sanitize-recover=all "$probe" \
    kernel/kwin_vm.c kernel/kwin_pe.c compat/dll/kwin_link.c compat/dll/kwin_dll.c \
    compat/dll/kwin_dll_vm.c -o "$WORK/load_flags" && "$WORK/load_flags"
)
```

## c003 replay · host only

Use the same variables as above and an existing private route build.
`$WORK/source` is the staged M19 tree with its launcher ISO. The joint
check needs GNU patch, make, GCC, Pillow and fonts. The XUL site checks
need GNU objdump. All commands are offline, with no new guest boot.

```sh
d=compat/m19-sidecar
python3 -B "$d/integration/combined.py" --route "$M19_PACKAGE"
python3 -B "$d/startup/check_host.py" --m19 "$M19_PACKAGE" --repo "$WORK/source" \
  --release "$RELEASE" --inputs "$WORK/inputs"
python3 -B "$d/acceptance/replay_controls.py" --repo "$PWD"
python3 -B "$d/acceptance/replay_controls.py" --route "$M19_PACKAGE" --repo "$WORK/source" \
  --launcher-iso "$WORK/source/build/kamenos-win64-exe.iso" \
  --release "$RELEASE" --inputs "$WORK/inputs"
python3 -B "$d/imports/inventory.py" --core "$RELEASE/core" --release "$RELEASE" \
  > "$WORK/m18-ranked.json"
python3 -B "$d/imports/inventory.py" --core "$RELEASE/core" --release "$RELEASE" \
  --source "$M19_PACKAGE/source" > "$WORK/m19-ranked.json"
python3 -B "$d/imports/check_reports.py" "$WORK/m18-ranked.json" "$WORK/m19-ranked.json"
python3 -B "$d/imports/check_reports.py" "$WORK/m18-ranked.json" "$WORK/m19-ranked.json" \
  --tsv > "$WORK/ordinary-gaps.tsv"
for check in window/peek_sites render/caps_site render/paint_sites; do
  python3 -B "$d/$check.py" "$RELEASE/core/xul.dll" || exit 1
done
```

## Handoff by owner

- **Startup:** pinned dependentlibs.list is mozglue → nss3 → gkcodecs →
  lgpllibs → xul. A static EXE call uses LoadLibraryExW flags 8. With an
  empty dependency set, the current host provider returns error 87 for
  those flags versus 126 for flags 0/0x200. This is not a later guest stop.
  The supplied launcher caps image size at 2 MiB (launcher.c:157), and
  kernel/kwin_vm.h:11 plus kwin_vm.c:195 cap aggregate data pages at 8,192;
  XUL's mapped image spans 43,507 pages. Main-team review is required.
- **[Imports](imports/README.md):** 1,798 normal and 535 delayed XUL imports.
  On supplied M19, 445 normal requests lack an exact provider, 25 more
  have only late helpers, 388 delayed names have no match, and three
  policy refusals are separate. A match is not a usable implementation.
- **[Window](window/README.md):** stock M19 BIOS consumes a posted wake
  on an input-only peek (fixture assertion 308 twice). The proposed
  PM_QS fix passes BIOS and UEFI with the same PE, plus 510 host checks
  and 65,613 existing checks per optimized/sanitized run.
- **[Rendering](render/README.md):** one isolated RASTERCAPS proposal.
  BIOS and UEFI reproduce 0 / exit 38, then 0x2809 / exit 0 with identical
  probe PE; 48 altered lab records rejected. Existing GDI 1,814 and bridge
  534 checks each pass normal/sanitized. No Firefox drawing is implied.
- **Acceptance and integration:** validation and packaging only. Proposed
  changes to kernel/win_user32.c and kernel/win_gdi.c are detached textual
  diffs; tests use temporary copies. Neither is in the signed route.
