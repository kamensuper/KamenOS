# Sealed process-pair proof

    python3 -B compat/firefox/tests/check_child.py "$FF_INPUTS"
    python3 -B compat/firefox/tests/check_child.py "$FF_INPUTS" --no-sanitize
    make -j3 kwin-firefox-child-iso
    iso=build/kamenos-win64-child.iso
    trace="$(realpath compat/firefox/tests/trace_child.sh)"
    chmod +x "$trace"
    for rng in +rdrand -rdrand; do
      python3 -B compat/tests/boot_guest.py "$iso" "child-bios-$rng" \
        --ram 512 --cpu "max,la57=off,+nx,$rng" --checker --protect --qemu "$trace"
      python3 -B compat/tests/boot_guest.py "$iso" "child-uefi-$rng" \
        --ram 512 --cpu "max,la57=off,+nx,$rng" --checker --protect --qemu "$trace" \
        --ovmf-code "$OVMF_CODE" --ovmf-vars "$OVMF_VARS"
    done
    python3 -B compat/firefox/tests/check_child_boot.py "$iso" child-{bios,uefi}-{+,-}rdrand

    python3 -B compat/firefox/tests/check_child_controls.py child-{bios,uefi}-+rdrand

Use fresh directories. The guest has no network, physical disk or host
mounts. Keep entry.log and the ISO private: they contain third-party
machine code. Only release aggregate evidence, sources and instructions.

This is not firefox.exe. The opt-in KWIN_FF_CHILD profile exercises one
real suspended CreateProcessW from a KamenOS Win64 parent while its two
verified VCRUNTIME DLLs remain attached. The child is an independently
sealed KamenOS test driver, not a byte copy of the parent or a Firefox
process. Each task has a private page table, stack, TEB, registers and
FX save area. They check different PID/TID values and intentionally
different values at the same virtual address. The parent polls before
ResumeThread, waits after it, checks the exit code and closes both
handles. Only a verified child terminal call can signal that status.
The two DLLs detach in reverse order. A hardware trap, unknown call,
unsupported policy or a timeout is never a successful child exit.

The replay checks the CPU trace independently of the serial protocol:
four ordered vendor DLL calls, seven parent calls and replies, a second
CR3 only after resume, two matching child PID/TID reads and the exact
terminal ExitProcess trap before the process wait returns. A duplicated
call, altered register, wrong child root or stale serial hash rejects
the replay. As in the scheduled CRT proof, only an immediately adjacent
RF-resumed identical architectural state can collapse to one sample.
Keep rejected or ambiguous traces separate; do not broaden acceptance.

## Supported boundary

Only the supervisor can provision the single, pre-admitted sealed child
and its target validator. The CreateProcessW import is available on that
specific route, never globally on the ordinary launcher. The regular
806-slot audit must not credit this conditional route as generic support.
The scheduler switches only the primary task in each process; another
thread pool cannot be active concurrently in this two-task profile.
The supervisor must call kwin_ff_child_current at dispatch, check guest
service origin and role, use kwin_ff_child_call before ordinary handlers,
route unclaimed operations solely in the caller's validated namespace,
and reject any non-drained completion before tearing down both VMs.

The x64 process/security attributes subset accepts the exact UTF-16
image and command line from immutable startup snapshots, an identical
default directory/environment, no inherited handles and the supported
suspended, Unicode and extended-start flags. Explicit environment blocks,
custom attributes/stdio, additional jobs and nonmatching images are
rejected. Only the AMD64 machine, DEP and no-descendant protections which
this profile enforces may pass the extended-list validator. In particular,
unsupported Mozilla mitigation requests cannot silently be discarded.
This is a prerequisite, not support for a real browser child, launcher
policy, cross-process memory access, foreign thread control or IPC.

Handles are created as a pair with synchronize/query rights plus resume
only for the new primary thread. They use the existing typed, revocable
broker; closed copies cannot escalate rights and closing both handles
does not kill a running child. The host test independently covers an
immediate launch with repeated timer preemption, finite timeout,
noninheriting restricted handles, job rejection, capacity exhaustion,
tampered startup records, an unapproved terminal call and FX isolation.

## No-child EXE role (different profile)

The optional private EXE dispatcher may explicitly bind
kernel32.dll!CreateProcessW to kwin_invoke_address(KFC_CreateProcessW)
only in its KFC_ROLE_EXE_NO_CHILD role. The supervisor must authenticate
the source and route before calling kwin_ff_child_restricted. There is
no permitted child VM in this role. This is a policy refusal, **not**
a second functional child launch route or a reason to credit the
ordinary import audit. The helper is independent of the two-process
scheduler, and requires only the job provider in addition to the VM
and process ABI.

The policy checks the active address space, normal guest frame, return
address, thunk and live broker owner; a protocol error aborts dispatch.
A well-formed supported call returns FALSE with LastError set to SDK
ERROR_CHILD_PROCESS_BLOCKED (367). Malformed or unsupported requests
fail with the corresponding specific error. No handles are created and
no output PROCESS_INFORMATION bytes are written. There is no host path
lookup or change to a caller's requested mitigations. The host child
test also covers this restricted role with and without extended
attributes, mismatched CR3/role, TEB errors and output canaries.
