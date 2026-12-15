# NativeRelay: a bounded, preemptive Win64 thread test

NativeRelay is a 6.5 KiB self-authored PE for the opt-in lab. It uses standard
KERNEL32 imports, not private interrupt instructions. A new process starts
one real worker at CPL3 on the same virtual CPU. The worker and main thread
share their PEB and an allocated RW/NX page but have independent guarded
stacks, TEBs, GS bases, TLS slot values, last errors, integer registers and
x87/SSE state. An ordinary worker return passes through a tiny user RX
adapter to ExitThread. Nothing from a guest pointer runs in kernel mode.

## Reproduce from the source root

```sh
# No cross compiler required to embed the reviewed source and PE pair.
make kwin-native-tls-iso
python3 -B compat/tests/boot_guest.py build/kamenos-win64-native-tls.iso ../relay-bios \
    --cpu qemu64 --protect --checker
python3 -B compat/threads/check.py --selftest ../relay-bios/serial.log
python3 -B compat/native-tls/check_native.py ../relay-bios/serial.log
# Optional independent Clang + MinGW-w64 rebuild against the included PE:
make -C compat/native-tls verify
```

For UEFI use a new output directory and append `--ovmf-code "$OVMF_CODE"
--ovmf-vars "$OVMF_VARS"` to the boot command. The serial check also works
on composite lab logs. Do not execute the negative fixtures on your host.
The reference PE is produced with Clang 19.1.7 (MSVC x64 target),
x86_64-w64-mingw32-gcc 14.2.0 and GNU binutils 2.44; `verify`
checks byte equality rather than accepting a successful compile alone.

This ISO also runs the prior Relay.exe regression independently, plus
the existing developer diagnostics before the desktop. Underlying guest
checks use distinct KWIN-THREAD and KWIN-NATIVE markers. The new executable
is embedded only with KWIN_NATIVE_TLS=1 and runs only with the explicit
kwin-native-tls boot token. Omit the token for a baseline run.

## Native thread-local storage

This fixture uses compiler-generated `__declspec(thread)` access in
native_tls.c. The compiled object references _tls_index and the Windows
x64 GS:0x58 pointer with a COFF SECREL fixup. The fixture has 64 bytes
of prefix data before the thread-local object: an incorrect assumption of
zero offset cannot pass. It is linked at 0x500000 but staged at 0x400000;
a relocated image pointer in the initialized bytes is checked by both
threads. The EXE declares an 80-byte template, a 16-byte zero tail and
64-byte alignment. There is no emulated TLS runtime or custom TLS syscall.

The worker starts with a fresh template captured by the loader before any
user instruction. The pages are RW/NX. The primary mutates its own storage
before the worker starts; the worker must see initial values regardless.
Each thread updates its private marker and counter through sixteen event
hand-offs. Successful runs leave counters at 33 and 50; the kernel also
checks them independently against the two expected TEBs, slots, object
layout, image pointer, distinct markers and zero tail. The separate serial
checker rejects six mutations of those native TLS records. The adapter
supports up to 64 KiB of static data for one additional worker, no user
callbacks, and no allocation while the live thread is created.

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
thread reuse. This isolated fixture has no DLL thread lifecycle,
APCs, arbitrary process creation, or shared services with other labs.
`CloseHandle` uses selector 0x364 and thread/event handles use the 0x59 prefix.
Published VM mappings and W^X checks are not relaxed.
