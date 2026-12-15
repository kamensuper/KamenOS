# Win64 signed-startup services

Scope: five pinned release images, ordinary imports only. The import counts
are candidate service routes, **not** evidence that Firefox has run. The same
supervisor-side handlers are tested with checked Win64 call frames, a real
KamenOS VM, private startup snapshot, heap, arena, section aliases and sealed
permissions. The tests execute no Mozilla or Microsoft instruction.

From the project root using the separately authenticated input directory:

```sh
python3 -B compat/firefox/tests/check_cs.py "$FF_INPUTS"
python3 -B compat/firefox/tests/check_bootstrap.py "$FF_INPUTS" --no-sanitize
python3 -B compat/firefox/tests/check_bootstrap.py "$FF_INPUTS"
python3 -B compat/firefox/tests/check_bootstrap.py "$FF_INPUTS" --no-entropy
make -C compat/firefox-identity RELEASE="$FF_RELEASE" INPUTS="$FF_INPUTS" check sanitize
make -C compat/memory check sanitize
```

- 19 recursive-critical-section and three standard-handle import slots.
  Single CPU only. The two-lane Relay paths are tested separately, not
  selected for the single-lane launch. A standard handle slot is not a
  capability; the handle broker checks ownership at use.
- An additional 40 ordinary import slots across five images, with 25 distinct
  names in the bootstrap provider. The NT query uses the same memory state
  as VirtualQuery, with checked immutable module records, including mapped
  private DLLs. Only MemoryBasicInformation is supported. Self-reads require
  the current-process pseudo handle and preflight the complete span; failed
  reads never partially copy. Overlapping copies need a snapshot (1 MiB cap).
  No foreign process, host address, or RWX access. The Ex memory calls retain
  the VM's existing NX-only bounded private arena and allocation semantics.
- The standalone profile is unpackaged and single-CPU. Processor information
  derives from CPUID. The calibrated boot TSC has microsecond resolution;
  there is no guest system suspend. Interlocked SLIST transactions serialize
  at supervisor boundaries and require Win64 alignment. LocalFree accepts
  fixed process-heap blocks, not movable handles. NT error translation covers
  a bounded set, with ERROR_MR_MID_NOT_FOUND for unknown codes.
- Pointer encoding needs a private per-process key. A trusted CPU entropy
  source is mandatory. The denied-entropy test proves there is no fallback
  to a static key, address, PID, or timer. This is separate from launch-time
  CFG enforcement and cookie seeding. No execution gate is relaxed.

## Synchronous waits and startup timers

```sh
python3 -B compat/firefox/tests/check_wait.py "$FF_INPUTS"
bash compat/firefox/tests/check_handles.sh
python3 -B compat/firefox/tests/check_query.py "$FF_INPUTS"
bash compat/firefox/tests/check_sections.sh
```

Ten additional ordinary routes in the five signed files: timers and
SetWaitableTimerEx, Sleep, non-alertable WaitForSingleObjectEx, explicit-rights
events and semaphores, recursive mutex creation/release. There are no named
objects, security descriptors, APCs, high-resolution kernel deadline support,
or resume contexts. A watchdog expiration aborts instead of returning a fake
timeout. Normal relative deadlines round up to microseconds and are serviced
at available interrupt/scheduling boundaries. Absolute deadlines are converted
once using the guest clock. Duplicates share state and may only narrow rights.
The optional two-lane test proves actual wait, timeout, handoff and reacquisition.
The launcher remains single-lane, without an abandoned-mutex recovery path.

## Fiber-local storage and synchronous run-once continuations

```sh
python3 -B compat/firefox/tests/check_local.py "$FF_INPUTS"
python3 -B compat/firefox/tests/check_local.py "$FF_INPUTS" --no-sanitize
```

This provider covers 13 ordinary imports (three in firefox.exe, one each in
mozglue and msvcp140, and four in each VCRUNTIME). Tests model calls and
returns on inert, sealed Win64 mappings; they do not execute the PE files.

Bind the owning process's approved-target predicate ONCE after sealing,
before allowing any user service, at the same live policy hook as the
CRT initializer: `kwin_ff_local_guard(&s->providers.local, &s->startup.callbacks, kwin_ff_live_target)`.
No execution is authorized by this binding. The predicate must reject all
invalid/unadmitted targets at runtime. Callback entry and continuation both
require a positive decision. The RX return page is at 0x4e220000, selector
0x2c8, not an import. The ordinary generated selector cannot resume a
callback. The original guest stack, immutable return destination, current
trusted thread, nesting, RX bridge bytes and callee-saved GPRs are verified.

The initial contract is one default fiber per supervisor lane (up to two),
127 usable FLS slots, 256 synchronous initialization records and nested
depth eight. FlsFree processes all non-null stored values with a registered
destructor; never cast a guest callback to a kernel function. Unimplemented
fiber switching, simultaneous contender execution while InitOnce is pending,
and abrupt teardown with undrained callbacks are not normal completion.
Guarded continuations are required for FlsFree with destructors and on the
first successful initialization, not for get/set of ordinary values.
`kwin_ff_local_pending` / `kwin_ff_local_drained` expose the cleanup state.
Release in failed-launch teardown only discards state, never calls a PE.

## Address waits and SRW condition variables

The three address-wait services and the Win32/NT condition variable
services share the SRW provider. The signed startup graph references 12
additional slots (4 Firefox, 5 mozglue, 3 msvcp140). The supervisor compares
1, 2, 4 or 8 bytes through the current VM, registers waits without a
lost-wakeup interval, and wakes by process and address, not value. An
unrelated wake, changed value alone, or watchdog expiry cannot manufacture
success. A pending condition variable sleep always drops its own lock and
reacquires it in the same mode before either a wake or timeout can return.
The NT form uses signed 100 ns intervals or an absolute UTC deadline and
preserves LastError. A Win32 timeout writes ERROR_TIMEOUT to the caller's
TEB. Condition variables currently require a private, aligned, zero-initialized
word and an unambiguous single acquisition. No cross-process signaling.

Run the following twice, with and without --no-sanitize:

```sh
python3 -B compat/firefox/tests/check_srw.py "$FF_INPUTS"
python3 -B compat/firefox/tests/check_wait.py "$FF_INPUTS"
python3 -B compat/firefox/tests/check_cs.py "$FF_INPUTS"
```

The optional KWIN_FF_WAIT_SCHEDULER variant also exercises a real two-lane
relay, including wake-vs-timeout ordering, a timeout held behind another
owner, and separate TEBs. The ordinary launcher is single-lane: finite waits
use the kernel clock; an unsatisfied infinite wait is bounded by the
supervisor's execution watchdog, never reported as a successful wake.

## Completion ports

Three additional Firefox imports (0x2d0–0x2d2) create private unassociated
completion ports, post packets, and dequeue or wait with a deadline. The
bounded broker provides eight isolated queues of 32 packets; handles use
the same access reductions, protections, generation and final-close
semantics as the other kernel objects. The packet's key and OVERLAPPED
value are opaque 64-bit values, not trusted pointers. Each dequeue validates
all outputs including physical aliases before consuming a packet and again
after scheduling. A timed-out poll clears the OVERLAPPED result, leaves
the packet queued on a late post, and reports WAIT_TIMEOUT. Closing a
blocked port handle reports ERROR_ABANDONED_WAIT_0 in the waiting TEB.

Only one CPU executes guest services. The ordinary launcher has no worker
threads or asynchronous files; attaching synchronous install files fails.
The two-lane test variant exercises actual peer post, late completion and
close while waiting. The queues are local to the guest: no host file
descriptors, processes or I/O channels are imported. Run check_wait.py
with and without sanitizers plus check_handles.sh and check_sections.sh.

## Current-process handles and jobs

Selectors 0x2d3–0x2da add eight ordinary imports in firefox.exe plus one
TerminateProcess import in mozglue. The typed broker opens only the guest's
current process ID, never a host or foreign PID. Query, set-quota,
synchronization and termination rights are checked independently; reduced
duplicates, stale generations and per-process isolation apply. Process
queries report the running guest's actual STILL_ACTIVE state. A real self
termination redirects through kwin_crtinit_nt_stop's checked RX terminal PC.
An NT stop is never a successful callback, entry or browser startup.

Private anonymous jobs support one attached process, basic limits with
the active-process flag, the membership list, completion-port association,
and genuine JOB_OBJECT_MSG_NEW_PROCESS packet delivery. Associated ports
are pinned separately from user handles. The assigned job persists until
teardown even when all user handles close. A full queue rejects assignment
before membership changes. Killing an empty job succeeds without ending its
creator; terminating an assigned job uses the same guest-only NT exit path.

No child creation, foreign access, impersonation, nested jobs or inheritance.
Future child providers must check kwin_ff_job_allows_unattached_child; false
means deny unless a separate implementation transfers AND enforces the full
job policy. Unsupported limits (including kill-on-close), named jobs, custom
security descriptors and untracked live accounting are never reported as
installed or measured. Extended-limit queries only return on empty jobs.
The ordinary launcher still stops before PE entry.

Run check_job.py "$FF_INPUTS" with and without --no-sanitize from
compat/firefox/tests, plus check_query.py, check_wait.py, check_handles.sh,
check_sections.sh, and compat/firefox/test_crtinit.sh "$FF_INPUTS". Job
tests use the real broker and terminal state transition over inert VM bytes;
they do not execute any PE code.

## STARTUPINFOEX lists

The three Win32 process/thread attribute APIs use caller-owned opaque
storage plus a private per-process mirror. Initialization supports the
two-call size negotiation and checks physical aliases. The list is bounded
to eight concurrent buffers with up to eight slots each. Updates retain a
snapshot of each referenced input; the supervisor rechecks bytes and job
rights both on further updates and at consumption. Replayed, forged or stale
lists cannot become a launch decision. Deleting a list does not close user
handles or dereference a stale job.

The supported requests are AMD64 machine type, mandatory DEP, restriction
on creating children, and a single eligible private job. Other policy bits,
non-inheritable or pseudo handles, arbitrary parents and unsupported security
requirements fail explicitly. A successful update means only that the
attribute was **recorded**, not enforced on any child. kwin_ff_job_attributes
returns the validated policy to a trusted caller; future CreateProcess
implementations must enforce all fields or reject the whole request. No
child is launched by these APIs. check_job.py covers the three new Firefox
imports and both regular and sanitizer test runs.

## mozglue primary identity and descriptor serialization

Selectors 0x2e0–0x2e8 cover nine ordinary mozglue imports. The guest has
one private non-elevated issuer and a local user SID; its primary token is
not an AppContainer, administrator, host account or impersonation token.
Only TOKEN_QUERY on the verified current-process object is supported.
Query outputs use Win64 nested *guest* addresses, required lengths and
real private handle generations. Unsupported information classes fail.

The ACL and absolute descriptor routines validate and serialize bytes in
the caller's private memory. LocalSystem, Administrators and AnyPackage
are SID data only. Constructing those bytes confers no membership, access
or privileges. Arbitrary ACL types, null DACL grants and relative descriptors
are outside this contract. No code applies a guest DACL to a host resource
or treats a serialized descriptor as permission to open anything.

Run python3 -B compat/firefox/tests/check_token.py "$FF_INPUTS" with and
without --no-sanitize. The fixture follows the verified mozglue calls'
argument shapes: 388-byte ACL, TOKEN_QUERY, TokenUser (88-byte capacity),
TokenAppContainerSid and TokenPrimaryGroup (76-byte capacities), known
SID types 22, 26 and 84, and ordinary access-allowed entries. It also
checks aliasing, invalid lengths and revisions, duplicate-right reductions,
stale handles and cross-VM failures. It does not execute PE instructions.

## Process mitigation and allocator hardening

The four signed firefox.exe imports here are HeapSetInformation,
Get/SetProcessMitigationPolicy and SetThreadInformation. Only
[ThreadDynamicCodePolicy](https://learn.microsoft.com/windows/win32/api/processthreadsapi/ne-processthreadsapi-thread_information_class)
is represented by the last service, scoped to the current thread. The
[process policy](https://learn.microsoft.com/windows/win32/api/winnt/ns-winnt-process_mitigation_dynamic_code_policy)
prohibits dynamic code without a thread exception. The enforced default
is accepted, opting out returns access denied, and memory-priority and
power-management requests are unsupported. No permission is added to
real thread handles. DEP and prohibition of dynamic code reflect
an actual audit of the sealed owner, active address space, NX enablement
and mapping leaf permissions. The arena and section interfaces permit
no new executable code, and new image mappings are forbidden after seal.
A request to weaken those protections fails. Only those two bits are
reported in the supported options mask or accepted as creation attributes;
the latter are stored in the validated startup record, not a child launch.
Other policies (including strict handles, signatures, image load) fail
explicitly; these calls do not certify the browser sandbox as ready.

HeapEnableTerminationOnCorruption for the process activates a one-way
private allocator check before and after each heap operation. Corrupt
control records and double, interior or cross-heap release of heap storage
latch a fatal supervisor failure for this process. The namespace also
checks the latch around nested service calls. Exhaustion and nonmutating
HeapValidate probes remain ordinary results. This does not emulate
Windows Error Reporting or diagnose writes within live allocations.

Run python3 -B compat/firefox/tests/check_policy.py "$FF_INPUTS" both
with and without --no-sanitize. Tests use actual VM, process, handle,
allocator and invoke code with two independent guest owners, rejecting
foreign handles, permission changes and new RX routes. No PE is executed.

## Thread identity, exit observation and yielding

The msvcp140 GetExitCodeThread and SwitchToThread imports now belong to
the wait service. DuplicateHandle and NtDuplicateObject can convert the
calling thread pseudo-handle into a process-local real handle with reduced
rights. A retained TID and completion code are shared across duplicates;
a completed thread remains signaled for repeated waits. No raw guest
handle can choose a foreign thread. The private CPU has no peer to yield
to without a scheduler. With KWIN_FF_WAIT_SCHEDULER, a successful yield
or Sleep(0) requests an actual context switch consumed by the immediate
scheduling boundary. These two API bindings do not enable worker creation
or imply a signed worker has run.

Run python3 -B compat/firefox/tests/check_wait.py "$FF_INPUTS" with and
without --no-sanitize. Both compile the one-lane dispatcher and also
exercise the real two-lane scheduler with modeled CPU/clock primitives.
The latter observes distinct TIDs and TEB errors across a forced switch,
a no-peer yield, wait/exit and repeated waits on duplicate handles.
