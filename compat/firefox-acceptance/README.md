# Windows Firefox: independent admission check

**A successful check means the isolated loader rejected the launch correctly.
It does not mean Firefox ran.** The current gate checks five unmodified files
from Firefox 157.0 for Windows x64, en-US. No Mozilla or bundled Microsoft
file is distributed with these test tools. Do not share the resulting private
build directory or ISO. A regular KamenOS build does not require these files.

## Reproduce

Use the KamenOS source tree containing the Firefox launch target. Keep the
other M9 test helpers in `compat/tests/` and `compat/reader-test/`. The tools
require Python 3, GnuPG, 7-Zip, KamenOS build prerequisites, QEMU with TCG,
and a matching OVMF code/variable template pair. Reference runs used QEMU
10.0.13 on Linux, one vCPU, q35, 512 MiB RAM. No virtual network, host disk
or shared filesystem is attached. QEMU reads the ISO read-only; UEFI receives
a separate scratch copy of its variable template for each boot.

Retrieve the public [Mozilla release files](https://archive.mozilla.org/pub/firefox/releases/157.0/)
in a fresh private directory. Use the exact filenames below; do not execute
the installer. The only network step is fetching those originals.

```sh
set -eu
umask 077
root=$(mktemp -d)
release="$root/release"
inputs="$root/inputs"
mkdir "$release"
url=https://archive.mozilla.org/pub/firefox/releases/157.0
for name in KEY SHA512SUMS SHA512SUMS.asc; do
    curl -fsSL --proto '=https' "$url/$name" -o "$release/$name"
done
curl -fsSL --proto '=https' "$url/win64/en-US/Firefox%20Setup%20157.0.exe" \
    -o "$release/installer.exe"

d=compat/firefox-acceptance
chmod +x "$d"/trace-*.sh
python3 -B "$d"/prepare.py --release "$release" --output "$inputs" --launcher-closure
make kwin-firefox-iso FF_RELEASE="$release" FF_INPUTS="$inputs"
iso=build/kamenos-win64-firefox.iso
```

The OpenPGP signature is over Mozilla's SHA512SUMS, **not** Authenticode.
The primary key fingerprint must be
`14F26682D0916CDD81E37B6D61B7B526D98F0353` (see
[Mozilla's release-key announcement](https://blog.mozilla.org/security/2023/05/11/updated-gpg-key-for-signing-firefox-releases/));
the pinned signing subkey is `827E658608679618CD349F93678E455D76767AA3`.
An isolated, offline keyring verifies the exact signed path and pinned SHA-512.
The extracted core must match the pinned 73-file manifest. Only the executable,
mozglue.dll, msvcp140.dll, vcruntime140.dll and vcruntime140_1.dll are staged
read-only. Their individual SHA-256 digests and complete source manifest are
in `inputs.json`. This is the bundled ordinary-import subset, not the browser
runtime; xul.dll is not included in this boot image.

Run from the same directory. Set `OVMF_CODE` and `OVMF_VARS` to matching
unmodified firmware files if they differ from Debian's 4M paths. Use a fresh
output directory for every boot.

```sh
out="$root/evidence"
for fw in bios uefi; do
    firmware=''
    if [ "$fw" = uefi ]; then firmware=--uefi; fi
    for rng in off on; do
        randomness=''
        if [ "$rng" = on ]; then randomness=--rdrand; fi
        case_dir="$out/closure-$fw-$rng"
        python3 -B "$d"/boot_firefox.py "$iso" "$case_dir" \
            --release "$release" --inputs "$inputs" --launcher-closure \
            $firmware $randomness --expect-stop
        python3 -B "$d"/test_controls.py "$iso" "$case_dir" \
            --release "$release" --inputs "$inputs" --launcher-closure \
            $firmware $randomness >"$case_dir/controls.json"
    done
done
python3 -B "$d"/check_matrix.py "$iso" "$out" \
    --release "$release" --inputs "$inputs" >"$out/matrix.json"
```

Without `--expect-stop`, the blocked startup returns **3**. An inconsistent
run returns **2**. A passing expected-stop check does not indicate application
startup. Use `--replay` with the original ISO and matching boot directory
to revalidate a case. Each build has its own ISO digest; do not compare
different builds as if they were the same binary. A locally rebuilt ISO
needs its own evidence. An exported log alone cannot prove a boot or be
replayed without the exact source inputs and ISO.

## Reading the evidence

- The independent checker locates each exact payload once inside the ISO's
  actual kernel ELF, in a page-aligned, non-executable, read-only load segment.
  It derives PE metadata, typed ordinary imports and first unresolved names
  separately from guest logging. Counts describe references, not API coverage.
- An expected stop requires the exact ordered CPL3 smoke checks, memory
  protection checks, hash/PE/link events and cleanup. Without RDRAND, cookies
  cannot be seeded. With RDRAND, only private, unpublished copies are seeded.
  With trusted entropy, a sealed private process is prepared but not activated.
  The independent oracle derives the DLL initialization order and TLS data
  from each pinned file. Its five read-only IATs are not populated. Neither
  path activates browser CFG enforcement, invokes a TLS callback or calls an
  image entry point. All runs must reach the desktop and power off by keyboard.
- A filtered TCG instruction and CPU trace requires actual CPL3 calibration
  blocks and address-space state. The five-image profile rejects execution
  in all five staged ranges. The legacy two-image filter covers entry windows
  only. Neither filter claims to cover unrelated addresses.
- The seeded five-image run also enters a **separate KamenOS control VM**.
  The checker verifies a real guard check, dispatch and GetCurrentProcessId
  return, plus four denied control paths. It checks instruction bytes, control
  flow, user stacks, TEBs, active CR3 values, arguments and return value from
  QEMU CPU records. A successful control is not a Firefox API call. The original
  images stay inactive and the pre-entry rejection remains mandatory.
- Negative controls alter copies of real evidence in memory: mismatched PE
  bytes, metadata, firmware, guard status, false execution claims, wrong CPU
  state, missing cleanup and other faults. All mutations must be rejected.
  The evidence files are for reproducibility, not remote attestation.

## What would count as real progress beyond this stop

1. **Entry:** a separate positive gate must bind the loaded address space and
   signed bytes to observed CPL3 CPU state before *and after* a real Firefox
   instruction. For this executable, the first block adjusts the stack and
   calls a routine; a translated address or a guest message alone is not enough.
2. **Launcher:** verified initialization and genuine launcher activity after
   entry, with actual service behavior, not stub returns.
3. **Browser:** real Gecko code in a functioning browser parent and the required
   process model. A compatibility demo, a launcher splash or parsing xul.dll
   is not a browser.
4. **Usable local page:** Gecko must load a fresh offline page with an
   unpredictable token, respond to user input and repaint changed content,
   with process/window evidence and clean closure. This is the first point
   at which the test can claim a working local browser.

