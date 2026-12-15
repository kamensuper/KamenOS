# Built-in PE probes

These are deliberately tiny local KamenOS tests. They do not install a
Windows application, execute a PE on the host or enable a generic loader.
Do **not** execute these files under Linux, Wine or Windows. Boot the
separate KamenOS lab image in an isolated virtual machine.

Run from the KamenOS source root using Python 3.9+ and x86-64 GNU binutils:

```sh
python3 -B compat/fixtures/generate.py --out build/kwin-fixtures
python3 -B compat/tests/check_fixtures.py --dir build/kwin-fixtures
objdump -p -d build/kwin-fixtures/writefile.exe
```

GNU as assembles the reviewed text sections. The generator rejects pending
ELF relocations, wraps the code in actual AMD64 PE32+ headers, and emits
the exact same bytes as files and C arrays. A fresh rebuild twice, PE
layout checks, known SHA-256s, header comparisons and negative serial
parser cases are host checks only. The probes all use a fixed preferred
base of 0x400000 with RX text at 0x401000. WriteFile's data section is
read-only after binding. No probe needs external network access.

| Probe | Required observable behavior in a diagnostic boot |
|---|---|
| marker.exe | Private CPL3 interrupt reports 0x4b57494e and exits 42. Run it again after the console case. |
| fault.exe | Deliberate invalid instruction: vector 6 at entry, contained in the test process. |
| writefile.exe | Named KERNEL32 imports via the Win64 ABI, no private interrupt in the caller. Writes exactly 18 bytes including LF, checks the reported byte count, then exits 42. |
| nx.exe | Stack fetch is denied at 0x6fffffd8, vector 14 error 0x15. A fallback invalid instruction is **not** a pass. |
| readonly.exe | RX text cannot be written even with an identical value: vector 14 error 0x7, RIP and CR2 at 0x401000. |

After capturing one **fresh** VM serial log per boot, use the matching
mode. Never mix transcripts, trim diagnostics or reuse a previous log.

```sh
python3 -B compat/tests/check_serial.py normal.log --normal --json
python3 -B compat/tests/check_serial.py probe-only.log --require-desktop --json
python3 -B compat/tests/check_serial.py probe-and-protections.log --require-desktop --protect --json
```

The checker verifies exact markers in order; an unexpected KWIN line,
panic, missing confirmation, wrong fault address or duplicate boot fails.
It does not authenticate the log or launch QEMU. Preserve the boot
runner's image hash and capture alongside it. See [FIREFOX.md](FIREFOX.md)
for the separate, offline browser dependency measurement.
