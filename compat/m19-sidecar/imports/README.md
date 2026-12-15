# Gecko import census: signed Firefox 157.0 win64 en-US

This is a non-executing host test. It does **not** admit a module, grant a
call, enter Firefox or Gecko, open a window or render a page. It does not
write the PE files. The M18 baseline is
`a27f3a930d1dd6ef671d34c9a9d37f27dd81d4bb`.
The supplied M19-Launcher-Route source is a separate comparison, not a branch
or a replacement baseline. The shared loader is unchanged.

## Replay offline

From that M18 checkout with this directory overlaid, on Linux x86-64:
Python 3, GCC, GNU ld, libc headers and OpenSSL development headers (-lcrypto).
GnuPG is needed for --release. No downloads. The private release directory
contains KEY, SHA512SUMS, SHA512SUMS.asc, installer.exe and the already
extracted core/ (all 73 files). The separate M19 ZIP is optional.

```sh
set -eu
umask 077
release=/private/Firefox-157-release
m19=/private/unpacked-M19-Launcher-Route
out=$(mktemp -d)
tool=compat/m19-sidecar/imports/inventory.py
python3 -B "$tool" --self-test
python3 -B "$tool" --core "$release/core" --release "$release" > "$out/m18.json"
python3 -B "$tool" --core "$release/core" --release "$release" \
  --source "$m19/source" > "$out/m19.json"
```

Add --summary to omit per-symbol rows. --core without --release still
checks the 73-file pin but **does not** re-verify the release signature.
--release additionally verifies Mozilla's detached OpenPGP signature on
SHA512SUMS and the exact installer's SHA-512; not an Authenticode check.
--self-test requires no release input; it exercises independent providers and
typed launcher controls only. It cannot produce an XUL inventory.

- core manifest SHA-256: `5f6e702d9a7ae48277aa3b39d050768913a9903e7f39f0c387e88fea07133816`
- xul.dll SHA-256: `f03eff796427769e02711488eae56fb7fd45a82f408ac84ef013ff79f9f19a17`
- 2,747 ranked records per full replay, including 2,333 direct Gecko imports.
  M18 ranked_rows_sha256: `d9cf6fa900432d0b6b1eda7559cfd0adaf354d06113c8bbf3bda7881ff92abe4`;
  M19: `1149c70814d8881ecd43267a8d927bee0c18da82c77c6dd9c86c03bb2ef8549a`.

## Measured, not inferred from launcher coverage

| Direct xul.dll requests | M18 | Supplied M19 |
|---|---:|---:|
| Normal / DLLs / ordinals | 1798 / 32 / 19 | 1798 / 32 / 19 |
| Exact bundled exports in launcher modules | 392 | 392 |
| Exact bundled exports outside the five | 685 | 685 |
| Ordinary provider candidate | 248 | 248 |
| EXE policy refusals, **not** usable implementations | 3 | 3 |
| Late helper only, **not** an ordinary route | 16 | 25 |
| Neither ordinary nor late provider | 454 | 445 |
| Delayed / DLLs / ordinals | 535 / 37 / 29 | 535 / 37 / 29 |
| Ordinary candidates for delayed names | 9 | 11 |
| Late helper only | 6 | 6 |
| Desktop-only contract | 130 | 130 |
| No matching provider or desktop contract | 390 | 388 |

### Triage order

1. **Private graph, main-team ownership.** All 1,077 direct bundled requests
   match non-forwarded exports (1,045 code and 32 data). The first request
   is nss3.dll!CERT_AddCertToListTail. NSS3 supplies 589, gkcodecs 80 and
   lgpllibs 16, all outside both five-image profiles. Naming an export does
   not place it in an admitted graph. NSS3 itself needs 250 external ordinary
   rows; only 114 have an ordinary candidate. Its zero-based row 6 is
   ADVAPI32!AddAccessAllowedAce (late only); row 7 AllocateAndInitializeSid
   has neither. These are table positions, not guest observations.
2. **470 direct external normal requests lack an ordinary route in both
   profiles.** First by table order: dbghelp.dll!SymFromAddr (index 938).
   The M19 delta adds nine late ADVAPI helpers, not ordinary coverage.
   All four additional modules need api-ms-win-crt-math-l1-1-0.dll!sqrt.
   Shared synchronization requests include InitOnceBeginInitialize and
   InitOnceComplete. Other high-priority normal names include GetDpiForMonitor,
   GetScaleFactorForMonitor and WICConvertBitmapSource. Eighteen unmatched
   XUL rows have a same-name route on a different contract; never alias
   automatically. Keep network activity off, including for ordinal imports.
3. **Policy stays intact.** CreateProcessW (no child role), WriteProcessMemory
   and CreateRemoteThread correspond to explicit EXE refusals; they do not
   imply permission for a Gecko caller. A negative result such as no attached
   console or no COM class is labeled separately. The 248 ordinary candidates
   include 70 source-reviewed bounded operations and two negative-result
   operations. Unreviewed routines remain unverified, never assumed complete.
4. **Deferred page path.** The 209 USER32 and 76 GDI32 references are all
   delayed. Desktop macros match 86 and 44 respectively; two USER32 names
   additionally hit ordinary user-object providers. The optional startup
   bridge's special PeekMessageW and DefWindowProcW are not general grants.
   M19 adds CoInitializeSecurity and CoCreateInstance matches; its class
   catalogue remains empty. No signed xul.dll delay plan exists here.

## How to read the ranked JSON

index is zero-based descriptor/thunk order within an image and table. Preserve
DLL + case-sensitive name or raw #ordinal. The two independent repository
readers must agree on every normal/delay reference. ExtraPE uses the existing
reader methods with the authenticated digest of each extra bundled DLL.
Full runs feed only the five verified launcher inputs to the host probe,
which rechecks SHA-256 and parses their PE metadata. The host-test VM has
no active CR3. Unreachable guest FX operations abort. No guest is run.

probe.c calls the unchanged EXE lookup and unique namespace owner checks.
late_probe.c asks the underlying late selector for candidate implementations,
**not** a caller-specific grant. The optional GUI inventory expands actual
desktop macros, not live callbacks. Controls check the 523 scheduled oracle
pairs, 391 distinct typed EXE/mozglue roles, four negative lookups and all
806 ordinary launcher-graph references (160 private, 643 provider candidates,
three denials). A route is not proof of API semantics. Missing means no exact
match within these banks, not necessarily absent elsewhere in KamenOS.

P0 private graph; P1 shared or startup-related ordinary gaps; P2 other
route/alias review; P3 other ordinary gaps; P4 ordinary behavior review;
P5 local-page delayed subset; P6 remaining delayed; P8 preserve policy;
P9 existing bundled exports. Within a tier, prioritize use by more of these
four DLLs, then direct XUL and descriptor order. This is structural triage,
not a call trace. Dynamic lookups and actual first execution are separate.

## Regression check and compact work list

After **both** full replays with --release above:

```sh
check=compat/m19-sidecar/imports/check_reports.py
python3 -B "$check" "$out/m18.json" "$out/m19.json"
python3 -B "$check" "$out/m18.json" "$out/m19.json" --tsv > "$out/ordinary-gaps.tsv"
```

This checks report consistency against the two frozen row hashes, recomputes
per-image summaries, verifies slot coverage, and checks the denial set and
delayed page shortlist. It does not authenticate the input binaries again.
The TSV keeps normal external gaps only, grouped by exact DLL and name or
ordinal. It includes every consumer image and zero-based table index.
Only regenerate the pins after reviewing changes in a new source profile.

Across XUL, NSS3, gkcodecs and lgpllibs there are 645 ordinary gap slots
but only **535 distinct requests**: 470 from XUL and 65 additional ones.
89 are shared (69 by two DLLs, 19 by three, one by all four). The count
of 535 here is coincidentally the same as the number of direct XUL **delay**
slots. Neither late-only helpers nor names on other contracts satisfy these
normal requests. M18 has 16 late-only and 519 without either route; M19
has 26 and 509. All ten differences are ADVAPI32 late-only additions,
nine direct and one dependency-only. No ordinary gap closes by this measure.
