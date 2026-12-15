# CRT decimal and hexadecimal conversion

Four ordinary msvcp140.dll imports in the pinned installation: strtod, strtof, wcstod and wcstof. This is a C-locale Win64 scalar conversion implementation, not evidence that the calling DLL has executed.

* Inputs are guest ANSI bytes or UTF-16 units. The numeric grammar is ASCII, including sign, decimal point, decimal e/E or hexadecimal p/P exponent, INF/INFINITY and NAN. Non-ASCII input terminates a numeric prefix. A failed parse reports its original pointer; a successful parse reports the first unconsumed unit. The optional pointer target is validated before parsing.
* Integer limbs and bounded exact division round directly to binary32 or binary64. No host strtod, host floating-point state or intermediate-double rounding of float is used. At most 800 significant decimal digits or 32 hexadecimal digits plus a sticky bit are retained. The scan budget is 65,536 units per call, including lookahead. Underflow is detected for inexact tiny values before rounding. Overflow yields signed infinity. Both set the active thread's CRT errno to ERANGE; exact subnormal powers of two retain the old errno. Signed zero is preserved.
* The same active FX gate as the scalar CRT math lane validates the originating service frame. The default masked nearest-even MXCSR mode is required. Only the low 32 or 64 bits of XMM0 change. No guest control word, native pointer or unrestricted state restore is accepted. No new guest addresses are reserved.
* This profile does not provide non-C numeric locales, alternate rounding modes, an invalid-parameter callback, or emulated hardware exception flags. Invalid service frames, inaccessible pointers and out-of-budget inputs stop dispatch.

Run from source root:

```sh
sh compat/firefox/test_crtconvert.sh /path/to/verified-closure
```

The host test checks the five hashes and all 806 normal import sites. It models only the CPU gate and platform hardware. Differential calls compare result bits, end positions and range status with the host's C numeric oracle while exercising the production VM and service code, including binary halfway and sticky-digit cases, signed zero, range limits and inaccessible guest ranges. No signed image is executed by this harness.

Reference: [Microsoft strtod and wcstod](https://learn.microsoft.com/cpp/c-runtime-library/reference/strtod-strtod-l-wcstod-wcstod-l).
