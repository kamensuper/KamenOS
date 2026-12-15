# Win64 process static TLS and callback lab

This exercises PE thread-local storage (TLS), not network encryption. It
adds one opt-in lifecycle path for built-in test files. It does not expose
arbitrary disk loading. The default EXE gate and both previous DLL staging
paths continue to refuse static TLS images.

## What runs

The same private user process runs ordinary AMD64 PE32+ code from the
MinGW-built `store.dll` and `thread_store.exe`. No KamenOS-specific imports
or custom PE sections are required by the clients. The DLL moves from
0x180000000 to 0x181000000; the EXE moves from 0x400000 to 0x500000.
Both directory #9 structures, callback arrays, and the pointers in the
static data templates therefore need actual base relocation.

Both guest modules load the TLS vector through GS:0x58, use their distinct
DWORD indices, and validate 64-byte-aligned live storage, an image pointer,
per-module seeds, zero fill, and isolation from the original template.
The DLL also uses TlsAlloc/Set/Get/Free to prove it can retain one of those
pointers through a dynamic slot without clobbering static TLS. The guest
EXE calls two imported DLL functions, checks mutations across calls, and
exits 42. A failed initialization variant and a fresh repeat run in new
private address spaces.

| Guest trace | Meaning |
| --- | --- |
| `ABDEXabde` | DLL callbacks A, B; DllMain D; EXE callback E; entry X; DLL callbacks a, b and detach d; EXE callback e. |
| `ABRabr` | DLL callbacks A, B; DllMain refuses R; rollback callbacks a, b and detach r. No EXE callback or entry. |
| `ABDEXabde` | Fresh process, clean template copy, repeat success. |

Letters are emitted by the actual guest with WriteFile. The host checks
the entire sequence, not just a success string. There are 16 TLS callback
returns and six DllMain returns across these runs, plus two EXE entries.

## Reproduction

From the repository root with the usual KamenOS build dependencies:

    make -C compat/tls check sanitize
    make -C compat/static-tls check sanitize
    make -C compat/tls rebuild      # optional, original MinGW GCC 14-posix
    make -j3 kwin-tls-iso
    python3 -B compat/tests/boot_guest.py build/kamenos-win64-tls.iso out-bios --cpu qemu64 --protect --checker --timeout 45
    python3 -B compat/tests/boot_guest.py build/kamenos-win64-tls.iso out-uefi --cpu qemu64 --protect --checker --timeout 45 --ovmf-code "$OVMF_CODE" --ovmf-vars "$OVMF_VARS"
    python3 -B compat/tls/tests/check_tls.py out-bios/serial.log
    python3 -B compat/tls/tests/check_tls.py out-uefi/serial.log

The standalone menu selects `kwin-probe kwin-protect kwin-dll kwin-life
kwin-tls`; a combined image can also enable the memory and GUI labs.
The exact transcript checker validates only the markers and their order.
Keep the boot reports, image hashes and terminal evidence alongside it.

## Boundaries

* The [installer](../static-tls/README.md) runs only before the VM seal and
  snapshots a bounded, validated callback array into private kernel data.
* The trusted lifecycle runner validates order and ownership and uses the
  same bounded CPL3 return gate as DllMain. TLS notifications take a null
  reserved argument; they are void, never a TRUE/FALSE veto. A timeout,
  fault or wrong return site aborts the process without more callbacks.
  The host test double exercises 70 such outcomes, without executing PE
  bytes on the build host.
* This proof targets a single primary thread and a fixed startup module
  graph. No thread notifications, dynamic image insertion, exception
  handling, general CRT or browser compatibility is implied. The fixture
  uses an explicit PE TLS directory rather than the vendor CRT. Ordering
  of the EXE notification after the DLLs is the lab policy, not a result
  of comparison against a specific Windows build.

Reference: [Microsoft PE format, TLS callbacks](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format#tls-callback-functions).
