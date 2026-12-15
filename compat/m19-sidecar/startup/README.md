# Signed startup: one boundary, not a browser pass

This sidecar is based on `firefox-m18` at
`a27f3a930d1dd6ef671d34c9a9d37f27dd81d4bb`. The current comparison is
**only** the supplied M19-Launcher-Route archive (manifest SHA-256
`14a8cdf65258ca515be0b4ba604c7afbc0f01417e4863b813544ae35bd28b5a0`).
It is not a diagnosis of a later branch said to reach nss3.dll.

## What stopped

| Evidence, both BIOS and UEFI, entropy on | Firefox EXE | xul.dll ran | Firefox window | Local page |
|---|---|---|---|---|
| M18 archived reports: 237 transitions / 231 services | launcher main | No | No | No |
| M19 archived reports: 608 transitions / 600 services | launcher main | No | No | No |

The original entry is `0x14003aeb0`; launcher main is `0x140020e40`,
CPL3, argc=4. In M19, `IsWow64Process` returned success. The EXE's delayed
`SHGetKnownFolderPath` with flags 0x5100 returned S_OK. A child request was
denied (367); COM activation returned 0x80040154. Both returned to the
signed code. Neither is the final stop. `LoadLibraryW("shell32")` succeeded.
**The second lookup**, from mozglue.dll for `shell32.dll!SHGetKnownFolderPath`,
entered `GetProcAddress` (0x242) and did not return. This is not a recorded
NULL return. See `compat/firefox-acceptance/route_prefix.py:108–112,173–181`.

`probe.py` checks the pinned reports, linked boot and serial digests, and
the two firmware paths, not a fresh CPU trace. M19 records 52,056 verified
RX bytes and 88 rejected controls per positive run. Both normalized PC
digests are `6a46b6707efbcca38afe936f47847422901f83515895fe5e69559ac32e285f10`.
The original four-argument invocation requests about:blank, not a local page.

## Isolating the failure

`requery.c` uses the upstream `test_ff_late.c` five-image host setup and
real provider code. No PE instruction executes. It models the EXE helper's
two data stores in private RW/NX memory, calls the real folder provider and
checks S_OK plus output. No signed input file is written. The MOZ lookup at
+0x56eb4 uses a separate literal at +0x9c98e and returns, *if admitted*, to
+0x56eba. In the host ABI test `kwin_dll_call` found the existing thunk and
left last-error unchanged. **`kwin_ff_late_observe` returned false**.
There was no MOZ grant, and the EXE delay cell was unchanged.

That is a provider-level reproduction, not an observed internal guest branch.
In `compat/firefox/kwin_ff_exe.c:430–447`, lookup and observation are separate.
`kwin_ff_late.c:67–81,355–373,388–426` has a SHELL delay group only for the
EXE; observing a nonzero result requires the matching caller, name address,
handle and delay cell. The signed MOZ literal is neither an ordinary nor
a delay import of that symbol. A successful lookup alone cannot authorize
the following guarded indirect call at MOZ +0x56edd. See also
`kwin_ff_live.c:329–346,398–422`.

**Main-team review only.** No loader change is applied. If their current
branch still stops here, this optional diagnostic-only diff would distinguish
the observation failure from a preceding service failure without exposing
addresses or changing the decision:

```diff
--- a/compat/firefox/kwin_ff_exe.c
+++ b/compat/firefox/kwin_ff_exe.c
@@ -446,2 +446,3 @@
-        return kwin_ff_late_observe(&s->late,&original,r->rax) &&
-            !kwin_memory_heap_failed(s->memory);
+        const bool observed=kwin_ff_late_observe(&s->late,&original,r->rax);
+        if (late && !observed) klog("KWIN-EXE: rejected late observation");
+        return observed && !kwin_memory_heap_failed(s->memory);
```

A real fix needs separate authenticated, same-process dynamic lookup and
guarded invocation with module lifetime, exact caller and target, and the
real folder backend. Do not lend the EXE's delay cell to MOZ, weaken CFG,
make identity pages executable, fake a NULL/success result or alter the
signed images. Retain the old negative controls. Check the original EXE
result, MOZ continuation +0x56eba, non-null guarded call, provider return
and continuation +0x56ee3; reject stale handles, wrong caller, wrong name
and missing grants. These tests deliberately characterize the old stop;
a changed stop requires new trace review, not looser expectations.

## Static route after the stop

`signed_path.py` verifies Mozilla's OpenPGP-signed SHA512SUMS, the installer
digest, 73-file core tree and prepared five-image closure. This is not
an Authenticode verification. On the exact PE files, two direct calls
inside EXE main (+0x232cd and +0x23467) target +0x263f0. The ordinary
non-GTest path references `dependentlibs.list`, opens it in `rt` mode
(+0x265b9), reads with fgets (+0x265f1), calls LoadLibraryExW with flags
8 (+0x2668c), closes the file (+0x26a07), requests XRE_GetBootstrap
(+0x26a27) and has a CFG dispatch at +0x26a48. The pinned XUL export is
ordinal 17, file-backed RX at **RVA 0x1970e70**. Validate relocated image
identity and executed bytes there before claiming bootstrap execution.
Neither the export nor a staged DLL by itself proves an executed instruction.

| Signed list order | SizeOfImage (bytes) | Span in 4 KiB pages |
|---|---:|---:|
| mozglue.dll | 757,760 | 185 |
| nss3.dll | 3,047,424 | 744 |
| gkcodecs.dll | 11,083,776 | 2,706 |
| lgpllibs.dll | 172,032 | 42 |
| xul.dll | 178,204,672 | 43,507 |

All five DLLs prefer 0x180000000. The signed list SHA-256 is
`612e53338b53449be39f2e9086e15edc7bb3e7aa56c9d65a9d53b9eb3c3cc77d`.
The script prints the individual pinned file digests. The five DLLs above
are **not** the launcher's five initial assets (EXE, mozglue, three CRTs).

**Independent host controls, not subsequent guest events:** the original
identity provider looked up `C:\Mozilla\dependentlibs.list` as not found
(2) while mozglue.dll was present. Check `kwin_ff_identity.c:106–129` and
the read-only fallback in `kwin_crtio.c:300–304`. For the registered
mozglue.dll, flag 8 produced NULL/87, refcount unchanged; a flag-0 control
returned the module, then released it. For absent nss3.dll in the standalone
`load_flags.c` test, flags 0 and 0x200 yielded 126; 8 and an unknown high bit
yielded 87. The argument filter in `compat/dll/kwin_dll_vm.c:136–146,180–181`
and `kwin_dll.h:43` precedes module search. The 0 control is a test of the
provider, **not** a proposed change to the application's arguments.

**Source ceilings in this archive only**, paths under `source/`, SHA-256:

* `compat/firefox/launcher.c:52–63,151–161,193–201`,
  `9bae9811cb043b8d9fe747b6fda41b102e4dbbf1b03d73f136d8c3e0d64a1756`.
  Five pinned assets. Its staging check rejects an individual image above
  2 MiB. This is not a general PE parser limit or a demonstrated NSS failure.
* `kernel/kwin_vm.h:8,10–11`,
  `725467ca666b0c3e4e665504daac573b46f5437564014a2dc3514aec6dac93ed`;
  `kernel/kwin_vm.c:186–195,235,243,247`,
  `6d289b9b777868cb5b5952dfa960ad238ddd2add8a59af63e9d02364f0dd47e5`.
  The aggregate map_owned data-page budget, including reserved arenas, is
  8,192 × 4,096 = 32 MiB per VM. This is not the 47-bit VA bound, guest RAM
  or a statement that every page of an image span must be committed.

## Reproduce privately, offline

Run at the M18 checkout root with this sidecar. Use absolute paths:
`BUNDLE` = supplied M19 directory containing manifest.json;
`M19_SOURCE` = staged M19 tree including the pinned dependencies, not
just the ZIP's source/ folder; `release` = private folder containing KEY,
SHA512SUMS, SHA512SUMS.asc, installer.exe and core/; `inputs` = original
read-only five-image prepared directory. Use Python 3, GnuPG and Linux x86-64
cc with UBSan. No fetch, boot, screenshot or host PE execution in these commands:

```sh
d=compat/m19-sidecar/startup
M19_BUNDLE="$BUNDLE" python3 -B -m unittest discover -s "$d" -p 'test_*.py' -v
python3 -B "$d/probe.py" archive
python3 -B "$d/probe.py" archive --m19 "$BUNDLE"
python3 -B "$d/signed_path.py" --release "$release" --inputs "$inputs"
python3 -B "$d/check_host.py" --m19 "$BUNDLE" --repo "$M19_SOURCE" \
  --release "$release" --inputs "$inputs"
```

`check_host.py` rechecks the supplied manifest, staged source and dependency
digests, both archived route reports and authentic inputs before compiling
the two host tests in a temporary directory. Exit 0 means the stated
historical behavior was reproduced; it is **not** a browser acceptance.

For a new **ordinary signed QEMU run**, use the separate acceptance monitor
with the matching M19 EXE ISO and fresh private output directory. Never use
the stock screenshot-producing boot mode to illustrate this stop.

```sh
python3 -B compat/m19-sidecar/acceptance/check.py --profile route \
  --repo "$M19_SOURCE" --release "$release" --inputs "$inputs" \
  --iso "$iso" --out "$new" --entropy both
```

Exit 3 on the route profile means verified partial evidence, not a demo.
Keep inputs, logs, images and VM state private. For a **pre-existing complete
M18** private case only, `probe.py replay --firmware bios --release "$release"
--inputs "$inputs" --iso "$M18_ISO" --case "$case"` always requests the
upstream replay-only mode (or choose uefi). The archive summaries alone
are not replay inputs.

Historical M18: the first folder call yielded E_NOTIMPL (0x5100 outside
mask 0xd600); the later non-return was IsWow64Process (0x3c5). M18
`kwin_ff_psapi.c:100` required RX on read-only identity pages. M19 already
addresses that distinction at lines 67–98,131 and accepts 0x5100 in
`kwin_ff_folders.c:134`. Do not carry those historical fixes forward blindly.
