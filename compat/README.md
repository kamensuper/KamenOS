# KamenOS Win64 bring-up

This branch is a narrow first execution gate for native x86-64 PE32+. It is not a Windows replacement and does not run Firefox. The reference is [Dean Plude's NovaOS](https://github.com/dean-plude/NovaOS), whose bundled Firefox uses a much broader native Windows ABI. KamenOS remains its own kernel and desktop.

## Build and boot the private diagnostic

Use this source with KamenOS's existing toolchain plus Python 3, xorriso and QEMU. The bundled fixture builder creates three tiny AMD64 PE binaries from local source. `make kwin-iso` keeps the experimental image separate at `build/kamenos-wincompat.iso`. `make` still produces the normal release menu and does not opt into the fixtures. The isolated test ISO adds the exact token `kwin-probe` to the guest cmdline and boots with an in-memory root filesystem. Boot in a disposable QEMU guest with enough memory (e.g. 512 MiB) and **no attached physical disks**. Use `-serial stdio` with QEMU, and check the recorded serial log with the acceptance script, not a grep of launch strings.

The planned serial success cases are a trusted import-free marker and exit, a contained deliberate invalid-instruction exception, a standard Win64 ABI test writing through a small user-mode import bridge, and a repeated clean exit. The bridge recognizes only named GetStdHandle, WriteFile and ExitProcess imports for the tiny console fixture. Guest buffers and pointers are checked. Do not feed this diagnostic arbitrary EXEs. No browser binary, Firefox user data or reference ISO is bundled.

## What remains before unchanged Windows Firefox

- A durable process and thread scheduler, Windows-style PEB/TEB and exception semantics, dynamic DLL loading with relocation/TLS/initialization and API-set resolution, safe shared sections and handle/IPC/process inheritance.
- A broader NT/Win32 runtime for files/profile/registry, timing, timers, timers/IO multiplexing, process creation and stable security semantics.
- Win32 windows/input and a real compositor path, font/text and graphics coverage, Winsock/DNS and clean TLS certificate handling.
- An unchanged, checked Mozilla Windows build opening an isolated test page with real text, JavaScript, and input. Static import coverage and a successful loader are separate evidence and cannot substitute for this gate.

See MILESTONE.md for development architecture and the QA evidence for what was actually observed.
