# Win64 process startup and primary-thread state

Signal.exe uses this path on the opt-in GUI ISO. The old console probes
have no TEB and still run separately. Normal boot never launches either
set of applications. This is a bounded compatibility subset, not a way
to open an arbitrary EXE or to start Firefox.

## Verify

From the source root, on x86-64 Linux with GCC, GNU Make and binutils:

    make -C compat/startup check
    make -C compat/startup sanitize

The tests use real startup serialization, process service code and VM
mapping/copy code. CPU registers and the physical allocator are simulated.
Separate ASan/UBSan builds exercise the same paths. Neither host suite executes
guest code. For a live check, run the GUI ISO per the milestone guide.
Signal.exe checks the GS-based TEB, PEB, EXE base, PID/TID, UTF-16 command
line, LastErrorValue, TLS round trip and clock **inside Ring 3**, then prints
STARTUP-OK before creating a window. Skip the claim if that marker is absent.

## Launch and lifetime

The trusted kernel caller supplies immutable UTF-8 input, image and stack
extents, a page-aligned startup base, and process/thread IDs. After mapping
the stack, executable and bridges, call kwin_process_map with a zeroed
kernel process record and a fresh unsealed VM. The convenience function
kwin_process_fixture supplies the diagnostic paths, environment, argument
and IDs. Seal once, require kwin_process_ready, then enter with the verified
TEB address and the initial stack pointer. On all paths release the kernel
record with kwin_process_release and destroy the VM. Do not retry with a
partially built VM.

The serializer preflights every size before emitting a little-endian guest
address. The mapping holds a two-page TEB, one-page PEB, normalized process
parameters, strings, optional loader inventory and four private environment
copy slots. It is user RW and NX, separate from the PE and its RX thunks.
The initial thread stack ends in a Win64 return slot and 32-byte shadow
space; the guard below the stack must be absent. No kernel pointer is put
in any of these guest structures.

The x86-64 gate saves FS_BASE, GS_BASE and KERNEL_GS_BASE on the suspended
kernel stack. After loading user selectors, it installs GS_BASE=TEB and
a trusted kernel GS base. The ISR reads the hardware CS, uses SWAPGS only
for user-origin interrupts, and switches back only on an actual return to
the user. Ordinary exit, protocol failure, fault and timeout all return
through kwin_arch_leave, restoring the three original bases as well as
the original CR3, CR2, registers and floating-point state. This is a
single-CPU, synchronous test gate, not a scheduler or thread context API.

## Supported data and services

* GS:0x30 is TEB.Self. GS:0x60 -> PEB+0x20 -> process parameters;
  ImagePathName at 0x60 and CommandLine at 0x70 are UNICODE_STRINGs.
* The optional startup module array places the EXE first and DLLs after
  it. PEB+0x18 points to a circular loader inventory: load/memory order
  include the EXE; the initialization-order inventory lists only DLLs.
  Each entry stores guest addresses, image size, entry point and counted
  full/base names. It is an initial snapshot, not a DLL initializer, and
  modifying these lists in the guest cannot change kernel dispatch.
* Process/thread IDs, pseudo handles and stack limits describe this one
  process. No other handle or cross-process operation is available.
* GetLastError and SetLastError share GS:0x68 with the other service
  adapters. There are 64 process-allocated TlsSlots on the initial thread.
  TlsGetValue clears the last error on success even when the value is zero.
  This is explicit dynamic TLS; PE .tls templates, callbacks, expansion
  slots and additional threads are not implied.
* GetCommandLineW returns the serialized guest pointer. GetStartupInfoW
  reports no inherited flags, handles or window overrides. CWD and
  environment queries read trusted immutable startup input, never a path
  or pointer taken from the mutable guest PEB. Environment copies are
  separately releasable, with a four-copy simultaneous limit. No file
  access, directory creation, profile inheritance or registry is implied.
  The authoritative export list is kernel/kwin_process_ids.h.

Tail arguments follow MS CRT quoting, including empty args, quotes and
trailing backslashes. Each serialized string is bounded to 32,767 UTF-16
units including NUL. The environment is case-insensitively sorted and
double-NUL-terminated. Keys are ASCII alphanumeric and underscore
(1–127 characters); values may be Unicode. Duplicate keys, malformed
UTF-8, addresses outside the low user half, misalignment, overlap and
undersized buffers fail closed. These limits are lab policy, not full
CreateProcessW parity. The Firefox-like paths in serializer tests are
only strings.

## Layout and behavior references

These are partial ABI descriptions. Microsoft warns that internal fields
may change. Stack/client fields, offsets not exposed by the SDK, extra
loader links and diagnostic handles are explicit x64 lab conventions.

- [TEB](https://learn.microsoft.com/en-us/windows/win32/api/winternl/ns-winternl-teb),
  [PEB](https://learn.microsoft.com/en-us/windows/win32/api/winternl/ns-winternl-peb),
  [loader inventory](https://learn.microsoft.com/en-us/windows/win32/api/winternl/ns-winternl-peb_ldr_data)
  and [process parameters](https://learn.microsoft.com/en-us/windows/win32/api/winternl/ns-winternl-rtl_user_process_parameters).
- [Command-line quoting](https://learn.microsoft.com/en-us/cpp/c-language/parsing-c-command-line-arguments),
  [environment order](https://learn.microsoft.com/en-us/windows/win32/procthread/changing-environment-variables)
  and [wide queries](https://learn.microsoft.com/en-us/windows/win32/api/processenv/nf-processenv-getenvironmentvariablew).
- [TLS allocation](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-tlsalloc)
  and [TLS retrieval and last error](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-tlsgetvalue).
