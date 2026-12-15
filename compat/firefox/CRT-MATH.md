# Win64 scalar math for the Firefox launch profile

Requires the CPU gate's kwin_enter_snapshot_fx and kwin_enter_restore_xmm
interfaces. Run:

    sh compat/firefox/test_crtmath.sh /path/to/verified-closure

Twelve names in the ordinary import tables (6 Firefox, 4 mozglue, 6
msvcp140 sites) use the default MSVC scalar ABI. XMM0 supplies the first
float/double and XMM1 the second. A second integer/pointer is in RDX.
The return is the low-width XMM0 scalar, a DWORD, or a 16-bit class. The
provider validates the active interrupt rather than reading arbitrary
saved state. No guest can supply the FX image or alter the kernel controls.

Classification, sign, rounding, fraction/exponent, scaling, sign copy and
quiet-NaN creation operate on raw 32/64-bit encodings. Preserve signed zero,
distinguish subnormals, round gradual-underflow ties to even, report ERANGE
on overflow and full underflow, and reject bad exponent outputs before
committing. Only default MXCSR controls are supported. This does not model
all floating-point sticky flags, traps, an alternate exception mode, x87
long double, custom user math error handlers or scheduled FX contexts.

The optimized and ASan/UBSan tests check real import identities and compare
6,000 pseudorandom inputs (including denormals) with host libm. The host
fixture simulates the interrupt-scoped FX transport; it cannot establish
that an authentic PE ran or that an entire browser is executable.

Sources: [MS floating-point primitives](https://learn.microsoft.com/en-us/cpp/c-runtime-library/reference/floating-point-primitives),
[frexp](https://learn.microsoft.com/en-us/cpp/c-runtime-library/reference/frexp),
[ldexp](https://learn.microsoft.com/en-us/cpp/c-runtime-library/reference/ldexp),
[nan](https://learn.microsoft.com/en-us/cpp/c-runtime-library/reference/nan-nanf-nanl),
[Win64 calling convention](https://learn.microsoft.com/en-us/cpp/build/x64-calling-convention).
