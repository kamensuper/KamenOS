# Ferry: two isolated processes and two synchronous pipes

Ferry is an opt-in, prevalidated **test pair**, not a general executable
launcher. Both address spaces are prepared from the same reviewed x64 PE,
at the same guest addresses but backed by distinct private pages and two
different page-table roots. The second cannot run until the first calls
CreateProcessW with the exact fixture path and a validated stdio pair.
No guest-controlled host path or arbitrary executable is accepted.

## Running the lab

From the source root, using the project's normal ISO and QEMU tools:

```sh
make kwin-pipe-iso
python3 -B compat/tests/boot_guest.py build/kamenos-win64-pipe.iso ../ferry-bios \
    --cpu qemu64 --protect --checker
python3 -B compat/threads/check.py --selftest ../ferry-bios/serial.log
python3 -B compat/pipes/check.py --selftest ../ferry-bios/serial.log
# Optional MinGW-w64 14.2.0 byte-for-byte rebuild:
make -C compat/pipes verify
```

For UEFI use a new output directory and append `--ovmf-code "$OVMF_CODE"
--ovmf-vars "$OVMF_VARS"` to the boot command. Composite lab logs also work.
Normal embedding validates the included source/PE manifest with Python,
without running a cross compiler. Keep this test inside the isolated lab;
one child case intentionally performs a read that faults.

## What is exercised

1. **Preparation and access checks.** CreatePipe supplies two directional
   ends per stream. Writing the read end and reading the write end both
   fail without moving data. The parent must remove inheritance from its
   own ends via SetHandleInformation. Extra inherited ends and a different
   executable path are denied. Child memory is neither aliased to parent
   memory nor populated by copying parent guest pointers. Only the two
   verified stdio tokens are published; stderr reuses the output token.
2. **Data and scheduling.** Each side runs ordinary guest instructions.
   The CPU gate changes CR3, GS, integer and floating-point state. Later
   interrupts independently check the live CR3 for the selected process.
   The parent sends twelve 96-byte packets; a child transforms the payload
   and replies. The total is 2,304 delivered bytes. The 64-byte pipe buffers
   guarantee short reads and backpressure. Synchronous writes stage no more
   than 128 checked bytes. Caller buffers are always read or written through
   the VM that owns the request, even when the peer is running.
3. **Refusal and teardown.** A non-inherited parent token and a stale handle
   are rejected. A child write sourced from a parent-only page fails before
   any bytes move. In the separate negative case the child then reads that
   private page directly: only that explicit child page fault can report
   status 0xC0000005 and resume the parent in its original VM. The two
   inherited references are retired at child exit; the parent observes
   broken pipes, closes remaining handles, verifies its original private
   data and exits 42. The kernel checks allocator recovery, then repeats
   the full exchange in a fresh pair. Normal child exit is 81 (hex 51).
4. **Independent checks.** The checker verifies ordered per-case counters,
   delivery, child fault address and status, main exit and cleanup. Its
   self-test rejects twelve mutated logs. Also require the base boot checker,
   terminal keyboard input and clean shutdown. Tick timing can change the
   switch count; accounting and actual data transfer are mandatory.

This is a fixed two-process authorization model, **not the Firefox sandbox**.
It does not implement unrestricted process launch, arbitrary child images,
ambient handle inheritance, named or overlapped pipes, completion ports,
full Windows process termination, general exception dispatch or a browser.
Child VM destruction is deferred until the parent returns to the kernel.
See Microsoft’s [pipe semantics](https://learn.microsoft.com/en-us/windows/win32/ipc/anonymous-pipe-operations)
and [redirected child I/O](https://learn.microsoft.com/en-us/windows/win32/procthread/creating-a-child-process-with-redirected-input-and-output).
