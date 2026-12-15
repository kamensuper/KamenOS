# KamenOS: five-file Firefox admission and section-view checkpoint

**The original browser is not running.** This source overlay belongs on an
unmodified copy of the KamenOS Win64 M9 source. It contains neither an
installer nor any Firefox/Microsoft DLL, ISO, executable, user file or profile.
Copy the contents of `overlay/` over M9 after checking the base-file hashes in
`manifest.json`. Build from the resulting project root. The accepted outcome
here is an explicit, clean **pre-entry rejection**, not launch.

## Reproduce

1. See [the independent admission check](../firefox-acceptance/README.md) for
   exact public release sources, signature verification, trusted installation
   inputs, build command and offline firmware runs. Its scripts require the
   M9 boot harness and the original signed Firefox 157.0 win64 en-US installer
   as a local build input, not a downloaded third-party browser build.
2. Run `bash compat/firefox/tests/check_sections.sh` (normal and ASan/UBSan)
   and `make -C compat/memory check sanitize` for ownership, alias, protection,
   lifetime, stale-handle and teardown checks. Neither command executes a PE.
3. For individual providers use the source tests under `compat/firefox/tests`,
   the adjacent provider Makefiles and scripts in `compat/firefox`. The checked
   Windows ABI thunks, sealed test VMs, real KamenOS memory implementation,
   and controlled simulated host registers are not proof of Firefox execution.

## What changed

- Process-local anonymous sections now support physical-page sharing across
  independent views. Unnamed, committed, non-executable pagefile mapping only.
  Eight 128 KiB backing slots, eight independent views, page-rounded sizes and
  64 KiB-aligned offsets. A view survives handle closure, other views survive
  unmap, and a slot is not scrubbed and reused until no handle or view remains.
  Read-only views remain NX; no arbitrary host, system, PE, external file or
  foreign process backing is accepted. No cross-process sharing is claimed.
- The broker routes only the actual launcher names under the exact 64-bit
  Windows DLL contracts. Six launch EXE and three mozglue mapping slots now
  have candidate providers. The dispatcher checks the same unique service
  owner as the resolver; no generic name fallback or missing-API stubs.
- File metadata, real process-local object facts, module queries, event waits,
  string/heap APIs, SRW lock and directory services were integrated to their
  bounded scopes. Physical alias checks cover buffers sharing section backing.
  These providers have not been called by Firefox. The launch attempt does
  not publish import tables, initialize external runtimes, or start a process.
- Effective live CFG dispatch, runtime protections, exception policy, dispatch
  for suppressed/override entries, full loader and TLS lifecycle, all required
  APIs, process creation and a real sandboxed parent/content environment are
  still required. The private guard rehearsal models branch frames over
  never-activated page tables; it is not an enforcement mechanism.
  Nothing disables the browser sandbox. No patch to original browser files.

## Observed signed five-image checkpoint

Locally built ISO SHA-256:
`e5c9c1d6f06ce387577c7a537d6a14103a5b8599fcabb6966d203e7217ddbac7`.
Kernel ELF SHA-256:
`6695bf9365dda607ca681a49aaebc02a20d5f9931c4e17d340124e6bff0c5cec`.
Those are observations for this build, not a guarantee of byte-identical
timestamps in an independently rebuilt ISO.

| Original | Local code/data | Service candidates | Missing | First missing by table order |
|---|---:|---:|---:|---|
| firefox.exe | 86/2 | 100 | 136 | NtQueryVirtualMemory |
| mozglue.dll | 45/4 | 73 | 113 | EnterCriticalSection |
| msvcp140.dll | 18/0 | 34 | 133 | _endthreadex |
| vcruntime140.dll | 0/0 | 14 | 21 | terminate |
| vcruntime140_1.dll | 5/0 | 10 | 12 | terminate |

806 ordinary slots: 160 local code/data candidates, 231 service candidates,
415 unresolved. The 105 additional delay-import entries are inspected, not
dispatched. Counts describe references, not unique APIs or a completion score.
No xul.dll or browser process is present in this build.

BIOS and UEFI both stopped before entry with guest memory reclaimed.
Without hardware entropy: `cfg-cookie`. With it: `cfg-dispatch` after
preparing private copies and rehearsing 1,311 candidate targets, 1,750
denials and 4,452 negative controls on inactive page tables. Reported
`live=0`, `enforcement=0`, `entered=0`, `published=0`, `reclaimed=1`.

The independent full-range CPU trace harness also passed all four cases:
BIOS/UEFI × RDRAND off/on. Each firmware pair rejected 49 + 52 deliberately
inconsistent evidence cases, 202 in all. Traces found no execution within any
of the five staged image ranges or guard gate; all cases shut down. Host
section and memory unit checks passed 8,804 and 14,836 assertions respectively
in normal and sanitized builds.

## Handoff, outside this frozen build

Separate peer checkpoints for CRT arguments/number conversion, recursive
critical sections, standard-handle slots, and private TLS setup were not part
of the verified image above. Review their respective source tests and update
the independent import oracle before integrating. Do not claim those slots,
method calls, or TLS initializers have run. The extra path wildcard matcher
was not ready; this build retains the validated two-call SHLWAPI path pair.
