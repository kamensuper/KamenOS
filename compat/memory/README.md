# Win64 process heap and anonymous virtual memory lab

This lab boots a fixed MinGW x64 console EXE six times in six fresh private
address spaces. It does not expose a general application launcher. It does not
run a browser. The executable imports thirteen memory functions, two process
functions and ExitProcess from KERNEL32.dll. No special diagnostic calls or
host-side substitution are present in its source.

## Reproduce

From the OS source root after normal build dependencies are ready:

    make -C compat/memory check sanitize
    make -C compat/memory verify             # optional; requires MinGW-w64
    make -j4 kwin-memory-iso
    python3 -B compat/tests/boot_guest.py build/kamenos-win64-memory.iso run-memory --cpu qemu64 --protect --checker
    python3 -B compat/memory/check_memory.py run-memory/serial.log

For a UEFI run append --ovmf-code and --ovmf-vars, each followed by its
matching read-only source firmware path, to the boot command. Use a new
output directory. QEMU gets a private copy of the variable store and no
disk or network interface. Normal OS boot has no memory diagnostics.
The optional fixture verification was tested using MinGW-w64 GCC 14.2
and binutils 2.44; another toolchain can produce different bytes.

The first and sixth run must call all thirteen exports (service mask
0xf01ff) and exit with 42. The middle four run ordinary API calls first,
then deliberately try one access to the first byte of the tested page.
A write after read-only protection must fault with #PF error 7. A read
after PAGE_NOACCESS, decommit or release must fault with error 4. Each
case must stop at CPL3 with the exact expected guest page and return the
kernel allocator to its pre-test byte count. Both terminal input and
clean shutdown are tested separately by boot_guest.py.

## Runtime contract

After mapping the process data but before VM seal, call kwin_memory_open
with the process and checked main-image size. Failure requires abandoning
the private VM. The caller must validate service frame and thunk origin
using kwin_invoke_args before kwin_memory_call. Close after leaving guest
mode, then release the process record and VM. The PEB advertises the same
opaque process heap as GetProcessHeap.

- GetProcessHeap(s), HeapCreate, HeapDestroy, HeapAlloc, HeapReAlloc,
  HeapFree, HeapSize and HeapValidate use 16-byte aligned, private NX
  storage. Up to eight heap identities (including the process heap), 2,048
  live allocations, and 4,096 unique tokens share a 2 MiB data pool with
  64 KiB set aside for token identities. Control records stay in kernel
  memory; tokens are never followed as pointers. A private heap's maximum
  caps its share but does not guarantee independent backing. Failed
  in-place growth leaves the old allocation intact. Freed space and
  growth are cleared. Executable heaps and exception flags are unsupported.
- VirtualAlloc, VirtualProtect, VirtualFree and VirtualQuery use a private
  8 MiB data arena. Reservations follow 64 KiB granularity; committed pages
  are 4 KiB. Only PAGE_READWRITE, PAGE_READONLY and PAGE_NOACCESS are
  supported. At seal time every arena PTE is absent. A committed readable
  page is NX. Decommit and release remove access and scrub the backing;
  PAGE_NOACCESS preserves existing contents for later protection changes.
  The bounded pool is physically preallocated. This is not a demand-paging
  system. Free/released frames belong to this VM until process teardown.
- Page updates are restricted to an already owned arena and pinned leaf
  entries. They cannot change image, bridge, heap, stack or startup pages.
  Changes validate the whole range first, with interrupts masked for a live
  guest, and invalidate changed TLB entries. The original single-CPU,
  no-PCID, non-global user-page assumptions still apply.
- VirtualQuery additionally describes mapped static spans and gaps. It
  reports main-image sections as MEM_IMAGE, not a complete loader inventory.
  It may split physically adjacent free ranges at internal arena limits.
  No executable allocation, file-backed views, remote-process memory,
  guard-page exception delivery, large pages or general-purpose JIT.
  Guest faults terminate the fixture; Windows SEH dispatch is not present.

## API references

- [VirtualAlloc](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-virtualalloc),
  [VirtualProtect](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-virtualprotect),
  [VirtualFree](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-virtualfree) and
  [VirtualQuery](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-virtualquery).
- [HeapAlloc](https://learn.microsoft.com/en-us/windows/win32/api/heapapi/nf-heapapi-heapalloc),
  [HeapReAlloc](https://learn.microsoft.com/en-us/windows/win32/api/heapapi/nf-heapapi-heaprealloc) and
  [HeapFree](https://learn.microsoft.com/en-us/windows/win32/api/heapapi/nf-heapapi-heapfree).
