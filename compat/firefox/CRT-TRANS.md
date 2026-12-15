# Win64 math ABI: transcendental functions and guarded _matherr

The authentic five-image ordinary tables use pow and log10 in mozglue.dll;
pow, powf, lgamma, lgammaf, lgammal in MSVCP140.dll; and __setusermatherr
in firefox.exe. They are eight exact IAT sites across seven distinct names.
This is a numerical implementation, not import aliases, a libm forwarder
or a substitute for application entry.

* kwin_crttrans.c uses the same restricted FX snapshot/answer gateway as
  kwin_crtmath.c. There is no guest-side FXRSTOR input. Only the numerical
  translation unit kwin_crtcompute.c uses floating point. The kernel saves
  the guest FX state and establishes its own default control state before
  these methods; only the initial masked, nearest-even scalar profile is
  accepted. Unmasked traps, custom controls, changing exception flags
  and a scheduler-owned FX context are outside this service's scope.
* The freestanding implementation has no host libm reference. Logarithms
  use binary range reduction plus an atanh series; powers use small integer
  squaring or range-reduced exponential. Log-gamma uses recurrence,
  Stirling with compensated evaluation near 1 and 2, and reflection with
  pre-reduced sine. The Windows long-double ABI uses 64-bit XMM input and
  output. Internal extended precision is not exposed as a guest type.
  Negative-base exponents above 2^64 use MSVC's non-integral convention.
* Error dispatch uses the actual guest process hook and live target
  predicate. A registered handler receives the 40-byte Win64 _exception
  in an isolated 64-byte slot plus inline name in the page at 4e120000
  (RW, never executable). No guest code is called by the kernel. Resume
  validates the protected continuation, nesting, FX controls and XMM6–15.
  Only retval is read back. Nonzero handler status suppresses the default
  errno update. The handler also covers overflow in ldexp. Underflow
  to zero reports ERANGE without a custom underflow handler. The profile
  has no Windows error-dialog subsystem.
* Run sh compat/firefox/test_crttrans.sh /path/to/verified/core. The host
  test checks exact input hashes and unmodified IATs, denial and nested
  callbacks, NaN/Inf, signed-zero, pole, tiny and overflow cases. It compares
  56,000 results to the independent host math library for each build. This
  is not a claim of correct rounding over every input. Simulated handler
  returns are separate from the optional hardware-ABI fixture.

[MSVC power](https://learn.microsoft.com/cpp/c-runtime-library/reference/pow-powf-powl)
[MSVC log10](https://learn.microsoft.com/cpp/c-runtime-library/reference/log-logf-log10-log10f)
[MSVC log-gamma](https://learn.microsoft.com/cpp/c-runtime-library/reference/lgamma-lgammaf-lgammal)
[MSVC handler registration](https://learn.microsoft.com/cpp/c-runtime-library/setusermatherr)
[MSVC _matherr](https://learn.microsoft.com/cpp/c-runtime-library/reference/matherr)
