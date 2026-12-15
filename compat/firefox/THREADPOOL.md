# Guarded Win64 default worker pool

The optional KWIN_FF_POOL_ENABLED profile owns eleven ordinary Microsoft
C++ runtime imports (0x320–0x32a) and two launcher wait imports (0x32b–0x32c). **Not registered in the normal
pre-entry, leaf or duo profiles.** It needs an actual two-lane worker.
Code never casts a guest PC to a function pointer, creates host threads,
or publishes a pointer from supervisor memory.

## Integration order

1. Compile kwin_ff_pool.c and compat/threads/kwin_threads.c with
   KWIN_FF_WAIT_SCHEDULER and expose KWIN_FF_POOL_ENABLED consistently to
   **every** translation unit using kwin_ff_namespace. Include the pool
   object only in the optional worker build. The namespace layout must
   match. The existing negative launcher profile is unchanged.
2. Before sealing, enable the handle broker, namespace and real relay,
   then call kwin_ff_pool_prepare(&n->pool,relay). The common namespace
   initializes the bank. A custom reduced dependency transaction instead
   calls kwin_ff_pool_enable(&n->pool,&n->handles,&n->reg) exactly once
   before its first import lookup. For the standard guarded transport,
   register kwin_ff_thread_pool(&n->thread,&n->pool) exactly once after
   both preparations, still before sealing.
3. Link the private registry and seal the VM. Bind the same verified
   target authority as the worker using kwin_ff_pool_bind. An unbound
   process cannot submit or execute callbacks. The authority must admit
   actual RX addresses belonging to this guest, not arbitrary pages.
4. Call kwin_ff_pool_call only from the scheduler-owned active Win64
   process. During an active thread_enter, after every successful
   service call kwin_ff_thread_service_tail(&n->thread,r) before the
   normal scheduler. A false result must stop the invocation. This tail
   arms the real secondary lazily and waits for final cleanup when safe.
   Waiting for outstanding callbacks may park the
   primary lane in kwin_thread_park_api.
5. The scheduler may poll kwin_ff_pool_ready at any time after binding;
   it never consumes an event, semaphore, timer or submission. Only the
   active secondary worker may call kwin_ff_pool_next. A zero fn means no
   ready callback. A nonzero job is dispatched by a checked CPL3 worker
   continuation with its 2, 3 or 4 Win64 arguments and normal ABI stack.
   Keep the completion cookie strictly supervisor-side. Call
   kwin_ff_pool_complete only after validating the exact worker return.
   An invalid cookie, owner, TID, target or return is fatal, not success.
6. Require kwin_ff_pool_drained before normal worker teardown. It checks
   that no objects, outstanding callbacks, armed waits, deferred releases
   or blocked drains remain. Fault cleanup tears down the whole private VM.

## Scope

* [Work](https://learn.microsoft.com/windows/win32/api/threadpoolapiset/nf-threadpoolapiset-submitthreadpoolwork)
  submissions are FIFO, including multiple submissions of one object.
  Close releases the object after its already queued callbacks finish.
* [Timers](https://learn.microsoft.com/windows/win32/api/threadpoolapiset/nf-threadpoolapiset-setthreadpooltimer)
  use checked Win64 FILETIME deadlines. Relative deadlines round up to
  the first whole microsecond. Periodic deadlines preserve phase. The
  requested coalescing window permits the chosen earliest legal time.
  Disarming leaves already queued callbacks intact.
  [Drains](https://learn.microsoft.com/windows/win32/api/threadpoolapiset/nf-threadpoolapiset-waitforthreadpooltimercallbacks)
  can cancel only not-yet-started callbacks. Running callbacks must
  complete through the worker before a blocked primary returns.
* [Waits](https://learn.microsoft.com/windows/win32/api/threadpoolapiset/nf-threadpoolapiset-setthreadpoolwait)
  require an owned, synchronizable event, timer, semaphore, thread, job
  or process handle. Only a live signal can consume a count. A timeout
  passes WAIT_TIMEOUT. A wait must be rearmed after its callback.
* [Deferred FreeLibrary](https://learn.microsoft.com/windows/win32/api/threadpoolapiset/nf-threadpoolapiset-freelibrarywhencallbackreturns)
  requires the live callback instance and an exact registered library
  base. Drop the reference on the validated return, not on request. As in
  the existing DLL service, static dependencies remain mapped until exit.

* [RegisterWaitForSingleObject](https://learn.microsoft.com/windows/win32/api/winbase/nf-winbase-registerwaitforsingleobject)
  supports the default worker and WT_EXECUTEONLYONCE. The obsolete I/O
  thread flag has no effect in this OS version. It uses isolated opaque
  registration IDs, validates the writable output and SYNCHRONIZE right,
  and passes exactly (context, timed-out BOOLEAN). A repeated registration
  resets its timeout after each completion. Mutex and custom pool modes
  are unsupported. No registration is a kernel handle.
* [UnregisterWaitEx](https://learn.microsoft.com/windows/win32/sync/unregisterwaitex)
  stops new callbacks. Queued and running callbacks are not discarded.
  The asynchronous path returns ERROR_IO_PENDING for outstanding work
  and can signal a caller-owned completion event after the last callback.
  INVALID_HANDLE_VALUE parks the primary until all that work returns.
  Self-deadlocking worker requests are rejected.

One CPU, one callback worker, 32 simultaneous opaque objects and 64
pending submissions, default environment only. Unsupported creation options
fail explicitly. Invalid void operations, overflowing queues, stale handles,
or attempts to block the only worker on its own pool stop the invocation.
This is not a general Windows thread scheduler or an APC implementation.

    python3 -B compat/firefox/tests/check_pool.py /path/to/verified-closure
    python3 -B compat/firefox/tests/check_pool.py /path/to/verified-closure --no-sanitize

The tests use the real two-lane KamenOS scheduler, process, handle table,
sealed VMs, linker and provider. Time, target admission and CPU context
changes are modeled. No Mozilla instructions execute in this test. Signed
DLL notifications or guest callback execution require separate boot proof.


## Independent CPU proof

With the guarded worker bridge present, run the private test-only kernel
from a clean tree containing the usual GUI and ISO dependencies:

    python3 -B compat/firefox/tests/boot_pool.py --out /tmp/kwin-pool-result \
      --both --ovmf-code "$OVMF_CODE" --ovmf-vars "$OVMF_VARS"

Omit the last line to run BIOS alone. This compiles a fixed, no-CRT
MinGW-w64 PE with exactly 23 ordinary KERNEL32 imports (13 pool APIs
plus ten supporting APIs). The test embeds it in a temporary kernel,
using the existing opt-in thread-lab hook instead of changing any normal
build target. It accepts neither arbitrary Windows files nor addresses.
All four permitted callbacks are identified before stripping and checked
against the same executable code and guest memory permissions. Another
real RX function is deliberately rejected.

Each firmware boots a read-only ISO without network or host volumes.
Two independent processes must exit 42 from CPL3, observe a distinct
worker TID in all four real callbacks, handle a delayed timer and both
signal and timeout results, release the acquired module reference on
callback return, and reclaim their resources. GetProcessTimes is sampled on
the primary, the worker, then the primary again. The same process must see
stable creation time and monotonic counters. A scheduled entry without
explicit ownership is rejected and no FX snapshot may be disclosed. The guest then boots its
desktop and shuts down normally through the terminal. Logs distinguish
scheduled waiter overlap from completion before the waiter arrived;
the exact switch count is not fixed. These tests are separate from
the signed DLL and launcher profiles and do **not** enter Firefox.

The current relay allows one secondary lifetime per prepared process.
This proves execution and teardown of a single pool cohort, not arbitrary
concurrent worker creation or recycling after teardown.
