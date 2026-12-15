# Win64 Firefox: bounded UCRT formatting

The five exact stdio import names cover ten ordinary slots in the signed
Windows x64 Firefox 157.0 startup closure (4/3/1/2/0). This includes both
__stdio_common_vsprintf and __stdio_common_vsprintf_s in VCRUNTIME140.
All VCRUNTIME140/140_1 api-ms-win-crt ordinary imports now have a provider
in the cumulative overlay. This is not a claim of full formatting support,
of all Win32 imports, or of PE execution.

    sh compat/firefox/test_crtfmt.sh /path/to/verified/core

The optimized and sanitizer builds use the KamenOS VM and real Win64 trap
argument decoder; signed-source imports are re-read and the five IATs
checked unchanged. Cases include standard vs legacy termination, _TRUNCATE,
counted secure writes, cross-page reads, wide/narrow C-locale conversions,
varargs on Win64's stack, LLP64 integer widths, signed minimum/maximum,
pointer width, precision and width via '*', and 320 differential cases over
trusted fixed-format strings. No guest format is given to a host formatter.

The service reads at most 256 va_list slots (8-byte Win64 ABI), 32,768
UTF-16 units or bytes per format/string and 32,768 output units. It stages
all output privately before checking that the destination does not overlap
its format, data, argument list or call frame, including section aliases.
The initial C/Windows-1252 text profile is required. The initial subset
handles d/i/o/u/x/X/p/s/S/c/C and %% with the applicable width, precision
and LLP64 modifiers. Unsupported conversions (notably floating point, %n
and positional formats), lossy conversions, non-NULL locale arguments,
invalid parameters needing handler dispatch, and resource violations stop.
This is a buffer formatter, not a stream implementation. kwin_crtfmt_text
returns ephemeral supervisor scratch to a future stream provider only.

References: [Microsoft Win64 ABI](https://learn.microsoft.com/cpp/build/x64-calling-convention),
[format syntax](https://learn.microsoft.com/cpp/c-runtime-library/format-specification-syntax-printf-and-wprintf-functions),
[vsnprintf](https://learn.microsoft.com/cpp/c-runtime-library/reference/vsnprintf-vsnprintf-vsnprintf-l-vsnwprintf-vsnwprintf-l),
[vsnprintf_s](https://learn.microsoft.com/cpp/c-runtime-library/reference/vsnprintf-s-vsnprintf-s-vsnprintf-s-l-vsnwprintf-s-vsnwprintf-s-l).
