# Relay: a bounded, preemptive Win64 thread test

Relay is a 4 KiB self-authored PE for the opt-in lab. It uses standard
KERNEL32 imports, not private interrupt instructions. A new process starts
one real worker at CPL3 on the same virtual CPU. The worker and main thread
share their PEB and an allocated RW/NX page but have independent guarded
stacks, TEBs, GS bases, TLS slot values, last errors, integer registers and
x87/SSE state. An ordinary worker return passes through a tiny user RX
adapter to ExitThread. Nothing from a guest pointer runs in kernel mode.

## Reproduce from the source root

```sh
# No cross compiler required to embed the reviewed source and PE pair.
make kwin-thread-iso
python3 -B compat/tests/boot_guest.py build/kamenos-win64-thread.iso ../relay-bios \
    --cpu qemu64 --protect --checker
python3 -B compat/threads/check.py --selftest ../relay-bios/serial.log
# Optional independent MinGW-w64 rebuild against the included PE:
make -C compat/threads verify
```

For UEFI use a new output directory and append `--ovmf-code "$OVMF_CODE"
--ovmf-vars "$OVMF_VARS"` to the boot command. The serial check also works
on composite lab logs. Do not execute the negative fixtures on your host.
The reference PE is produced with x86_64-w64-mingw32-gcc 14.2.0; `verify`
checks byte equality rather than accepting a successful compile alone.

## What must actually happen

* **First, repeat:** each side advances a shared turn counter six times in a
  loop with no kernel calls. At least ten timer-driven context switches are
  necessary. Each side checks an independent XMM4 marker across that loop.
  Then the worker responds to 16 calculation requests via auto-reset events.
  A slot is freed and reallocated while both threads exist; neither may see
  stale contents. The worker must return 73, the parent must read its status,
  close all handles and exit 42. A finite wait must also really expire.
* **Bad handles:** a non-executable start is rejected before publishing the
  thread. The manual-reset signal persists until reset. Reusing the object
  slot must not revive closed handles for signaling, waiting or closing.
* **Guard:** the worker writes one byte below its private stack and incurs
  the expected user-mode page fault. **Watchdog:** a non-yielding worker
  reaches the process tick limit. Both aborts reclaim the entire process.
  Handle counts in the statistics describe the instant *before* teardown;
  `reclaimed=1` is measured after teardown.
* The independent checker validates case order, CPL, RIP or fault address,
  counters and summary. Its self-test rejects nine altered logs. Separately
  require the base boot checker, desktop keyboard and clean shutdown.

This is not a general scheduler, loader, or browser. Limits: one trusted
process, two threads, one CPU, at most eight local handles, unnamed events,
a single wait target, fixed 64 KiB stacks, no automatic stack growth and no
thread reuse. This isolated fixture has no PE static TLS, DLL thread lifecycle,
APCs, arbitrary process creation, or shared services with other labs.
`CloseHandle` uses selector 0x364 and thread/event handles use the 0x59 prefix.
Published VM mappings and W^X checks are not relaxed.
