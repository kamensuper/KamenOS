# Supervised CRT worker profile

    python3 -B compat/firefox/tests/check_thread.py "$FF_INPUTS"
    python3 -B compat/firefox/tests/check_thread.py "$FF_INPUTS" --no-sanitize
    make -j3 kwin-firefox-spawn-iso
    iso=build/kamenos-win64-spawn.iso
    trace="$(realpath compat/firefox/tests/trace_spawn.sh)"
    chmod +x "$trace"
    for rng in +rdrand -rdrand; do
      python3 -B compat/tests/boot_guest.py "$iso" "spawn-bios-$rng" \
        --ram 512 --cpu "max,la57=off,+nx,$rng" --checker --protect --qemu "$trace"
      python3 -B compat/tests/boot_guest.py "$iso" "spawn-uefi-$rng" \
        --ram 512 --cpu "max,la57=off,+nx,$rng" --checker --protect --qemu "$trace" \
        --ovmf-code "$OVMF_CODE" --ovmf-vars "$OVMF_VARS"
    done
    python3 -B compat/firefox/tests/check_spawn.py "$iso" spawn-{bios,uefi}-{+,-}rdrand

Use fresh directories. The guest has no network, physical disk or host
mounts. Keep entry.log and the ISO private: they contain third-party
machine code. Only release aggregate evidence, sources and instructions.

This is a KamenOS application driver, not firefox.exe. It loads the two
signed VCRUNTIME DLLs from the verified release and executes their real
process and thread attach/detach entries. An approved CPL3 callback is
started via _beginthreadex(CREATE_SUSPENDED), GetThreadContext, then
ResumeThread. The primary checks the snapshot IP, SP, flags, selectors
and MXCSR before permitting the worker to resume. The worker checks
its private TEB and TID, then calls _endthreadex. The supervisor runs both
signed FLS destructors with their actual values, verifies their terminal
free calls, runs reverse thread detach and only then exposes exit status
to the waitable thread handle. The primary waits, retrieves the code,
closes the handle and runs reverse process detach. A failure is fatal to
this private attempt; it never becomes a browser-ready state.

The independent verifier checks the eight entry PCs, register arguments,
CPL, CR3, stack pointer, GS, return records, separate nonzero FLS values,
ordered matching frees, resume-before-entry and the worker status. A
consecutive repeated RF resume sample is coalesced only if all recorded
architectural state agrees modulo RF. The software gate itself accepts
the one measured restart frame 0x10202 only at the exact supervisor-
started entry and emits 0x202 for the user callback. No application API
or callback return accepts that alternate frame.

The conditional provider owns one secondary lifetime per prepared VM.
No binding in a non-scheduled profile. Only admitted, mapped RX targets
are callable. DLL entry and static TLS authority is separate from CFG
approval for ordinary callbacks. Every secondary has its own stack,
register/FX image, TEB, TLS seeding, FLS data, last-error and CRT state.
The scheduler must stay live for the full invocation and all callbacks
must finish before leaving it. One secondary, a 64 KiB stack, no foreign
targets or custom security attributes, and no dynamic code. The optional
host test stresses additional operations and TLS-bearing fixture modules;
those fixtures are not a claim that Firefox or XUL has run.

## Optional supervised default pool

With the default-pool provider linked, add KWIN_FF_POOL_ENABLED to the
scheduled profile only. Enable and prepare the pool on the same VM,
broker, DLL registry and relay. Before seal, attach it once via
kwin_ff_thread_pool. Bind both providers to the admitted callback
authorities after sealing. Call kwin_ff_thread_service_tail immediately
after each accepted active service and before rescheduling. Unscheduled
or unbound contexts cannot use this bridge. Run:

    python3 -B compat/firefox/tests/check_thread.py --pool "$FF_INPUTS"

The first nonempty pool starts the one secondary. A caller-created
thread and a pool therefore cannot both occupy a process' sole secondary
lifetime. The worker runs normal thread notifications, acquires a job
from the broker and passes only the specified arguments through Win64
registers. The kernel retains the job cookie. Returned work is completed
only after the exact return gate, stack, active thread and target checks.
An idle worker sleeps via scheduler polling, never spins in guest code.
A final idle close wakes the worker to perform FLS cleanup, DLL detach
and retirement before returning to the primary. Do not exit a guest
while asynchronous callbacks are outstanding: the closing attempt
must refuse completion, never discard unfinished work.

Host frame tests exercise two work submissions, a timed drain and a real
waiter wake, four-argument waits, two-argument registered waits, revoking
the callback approval, closing a never-armed timer and preserving the
return value of UnregisterWaitEx. They are distinct from the scheduled
CRT worker QEMU proof and do not claim a browser or pool job ran on a CPU.

## Suspended secondary context

GetThreadContext (0x32d) covers the verified MOZGLUE x64 import in
api-ms-win-core-processthreads-l1-1-1.dll. Both observed call sites
request a 1232-byte AMD64 CONTEXT with flags 0x10000b (control, integer,
floating point). Only an actual brokered THREAD_GET_CONTEXT handle to
the sole held, runnable, non-current secondary is accepted. Unscheduled,
waiting, terminated, foreign and pseudo-current targets are not serviced.
The selected fields come from the secondary's saved guest registers,
not the active processor. x87 pointers, reserved and inactive values are
never exported. Unsupported extensions/debug controls are rejected.
There is no write-back path from this copy into saved state. Preflight
checks 16-byte alignment, read/write access and overlap with the worker
stack, TEB, TLS and the caller's live frame. Host checks exercise the
initial suspended state and a later PIT save, reduced-rights handles,
nonrunning/termination cases, requested field masking and FX isolation.
