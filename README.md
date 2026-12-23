[Uploading README.md…]()
# KamenOS

**An independent x86-64 desktop operating system that can run an interactive Windows executable and reach the original Firefox launcher's `main()`.**

The shortest demo starts with a keypress. Launch `Signal.exe` on KamenOS and press **Space**. The Windows test program responds inside a window drawn by the KamenOS desktop. Click inside the window, close it, and the desktop is still there. The same test passed under both BIOS and UEFI in QEMU.

The harder demo ends at an exception. The original Windows build of `firefox.exe` gets far enough to execute its own launcher code. Following that failure gives us a concrete target for the next piece of the operating system.

[Try it in QEMU](#try-it-in-qemu) · [Windows compatibility](#windows-compatibility) · [Storage tests](#storage-tests) · [Next milestones](#next-milestones) · [Contributing](#contributing)

## What works today

| Area | Demonstrated behavior | Current limit |
| --- | --- | --- |
| Boot | Graphical desktop in QEMU and early boot tests on AMD A4 and Intel Atom machines | Device support varies by machine |
| Desktop | Multiple terminal windows, scrolling and interruptible commands | Multitasking is cooperative |
| Storage | Files, settings, wallpaper and terminal history survive a restart on a writable image | Physical USB persistence needs separate verification |
| Windows programs | A Win32 test application draws, receives input and exits cleanly | Compatibility is specific to the code paths exercised |
| Firefox | The original executable reaches the launcher's `main()` | No browser window or rendered page yet |
| Networking | TCP tests using lwIP | End-to-end internet access remains unverified |

These results come from separate development builds. Each test below describes what to look for when reproducing a milestone on a new revision.

## Try it in QEMU

Start with the desktop. With QEMU's x86 system emulator installed, run this from the directory containing a built `kamenos.iso` image.

```sh
qemu-system-x86_64 \
  -machine q35 -cpu max -m 1024 -vga std \
  -cdrom kamenos.iso -boot d
```

This example uses the default PC firmware and a virtual optical drive. It assumes you already have the ISO. The UEFI test uses a separate firmware configuration.

**First boot check.** Open two terminals. Run a long command in one, switch to the other, then return and interrupt the first command with Ctrl+C. Both windows should remain usable. This is a quick way to catch a regression where one application takes over the desktop.

**Memory experiments.** Start with 1 GiB. One development build reached a usable graphical desktop at 256 MiB. At 128 MiB it showed a graphics error, and the 16, 32 and 64 MiB configurations crashed. Treat 256 MiB as a useful regression target, not a guaranteed minimum.

## Windows compatibility

The application is the test. Each step exercises a different contract between a Windows binary and the system underneath it.

```text
        Windows executable
                │
        PE loader and imports
                │
          KamenOS Win32
                │
    KamenOS kernel and desktop
                │
        x86-64 machine
```

### One window, two input paths, a clean exit

`Signal.exe` is a small compatibility test program. Its name refers to the test binary, not the Signal messenger. A successful run must do more than reach the executable's entry point.

1. Launch the binary and confirm its window draws.
2. Press Space with the window focused. Check that the program responds.
3. Click inside the window to exercise mouse input independently.
4. Close the window and open a terminal to confirm the desktop still accepts input.

A screenshot proves the first step. A recording that includes the keyboard, mouse and return to the desktop captures all four. Repeat the sequence under both firmware modes when changing the loader or windowing code.

### How far does Firefox get?

The Firefox launcher makes a useful second test because its startup sequence was written independently of KamenOS. It can expose assumptions that a purpose-built test program never makes.

- [x] Bring up the Windows runtime paths needed for launcher startup.
- [x] Reach `main()` in the original `firefox.exe`.
- [ ] Initialize Gecko through `xul.dll`.
- [ ] Open a browser window and render a local HTML page.

The last recorded run stopped in Windows exception handling after reaching launcher code. The next useful trace is the one that identifies the earliest call where the application's expectation and KamenOS behavior diverge. The exception handler may be where the failure becomes visible, even if the cause is much earlier.

The first rendering target is deliberately offline. A local page lets us investigate runtime initialization, file access, window creation and painting without also having to debug DNS, TLS or a remote server.

## Storage tests

KamenOS has two ways to start a session. The live path lets the desktop run without a writable store. The persistent path uses a disk-backed filesystem with checksummed, copy-on-write checkpoints. A new checkpoint gives the system a way to commit changes while retaining a previous state for recovery.

The development USB image, `kamenos-usb.img`, was 512 MiB with roughly 179 MiB available for persistent data. The storage work includes EHCI and xHCI support for USB 2 and USB 3 controllers. Detecting a controller, writing to a drive and recovering a file after power-off are three separate hardware tests.

### The cold boot test

Use a disposable copy of the writable image. Check that the desktop reports persistent storage before starting. If the system falls back to a live session, changes made in that session can disappear on restart.

In the KamenOS terminal, use a fresh test file.

```sh
echo hello > Documents/test.txt
sync
```

Shut down the VM completely. Start a new VM process using the **same modified image** and run the following command inside KamenOS.

```sh
cat Documents/test.txt
```

The expected output is `hello`. Repeat with a document saved from Text Editor, change the wallpaper and check the terminal history. Each exercises a different part of the desktop's save and restore behavior.

### Beyond a single file

A short text file can survive even when a larger write would fail. Two development tests pushed the storage path further.

- **90,000 lines.** A file read back after a cold boot had exactly the same SHA-256 digest as the original. This catches changes that a line count alone would miss.
- **90 simulated interruptions.** The recovery tests interrupted operations to exercise checkpoint handling. Repeating those tests across physical controllers and drives is a separate hardware milestone.

## Next milestones

The most ambitious target is to open a local HTML file in an unmodified Windows build of Firefox, on a desktop booted from writable USB media. Edit the file in KamenOS, reboot, open it again and see the same page. That single demonstration would tie together the loader, runtime, graphics, input and persistent storage.

| Work area | What would count as progress |
| --- | --- |
| Runtime | Reduce the Firefox startup failure to a small executable that reproduces the same behavior. Keep the reproducer as a regression test. |
| Graphics | Paint a local page, cover the window with another application, then expose it and verify that the contents redraw correctly. |
| Storage | Repeat the cold boot test on physical USB 2 and USB 3 hardware. Record the controller, firmware mode and file digest. |
| Scheduling | Keep the editor responsive while a terminal command runs. Interrupt the command and verify the unsaved document is intact. |
| Networking | Move from isolated TCP tests to fetching a known response from a local server. Record where the first failed request stops. |

## Contributing

A useful contribution can start with one failing program and a few lines of output. For a compatibility issue, include the binary version, the last successful operation and the first unexpected result. For a boot issue, include the firmware mode, RAM size, image type and the last screen or serial message you saw.

### Working with coding agents

KamenOS gives a coding agent a concrete way to check its own work. For example, an agent investigating Firefox can trace startup across the loader and runtime, isolate a failing call, write a smaller test and boot a patched image. A second pass can check whether the original program gets further and whether `Signal.exe` still closes cleanly.

A change that suppresses an exception can make a log look better while leaving the application stuck. Include the observable behavior before and after the patch, the exact revision and the command used to reproduce it. If you only tested in QEMU, say so. Hardware reports are especially valuable when the same image behaves differently on a physical machine.

[Report a reproducible issue](https://github.com/kamensuper/KamenOS/issues) · [Review proposed changes](https://github.com/kamensuper/KamenOS/pulls)
