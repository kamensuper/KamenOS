# Initial MSVC locale for the Firefox launch closure

Use the usual SHA-checked 157.0 en-US x64 five-file directory:

    sh compat/firefox/test_crtlocale.sh /path/to/verified-closure

The eleven exact imports cover Firefox's per-thread mode call and ten
msvcp140 locale imports. No entry point, host locale, or third-party
localization data is used. KamenOS' own unsigned-short classifier is
compared across all 256 values for four existing string predicates.

- A private read-only page at 0x4e1f0000 contains six initial null
  LC-name pointers, narrow/wide C strings, numeric punctuation, and the
  16-bit class table. CP_ACP=0 and MB_CUR_MAX=1 are CRT initial values;
  they do not change the process Win32 locale or ANSI code page.
- A separate 12 KiB RW/NX VM span supplies 64 writable 152-byte Win64
  lconv structures. Each refresh takes place from trusted C-locale
  data; altering guest fields cannot affect any later refresh or thread.
- _configthreadlocale uses the active trusted TEB and thread ID.
  Drop the record with kwin_crtlocale_drop_thread before reusing a TEB.
  Locks recurse for the owner. Contended calls fail closed rather than
  pretending to wait. Never retire a thread while holding a locale lock.
- Query and explicit C are supported. Other names, including the user
  default and .UTF8, return NULL without installing a fallback. Bad
  input pointers, unsupported categories or invalid parameter-handler
  cases stop dispatch. This is not a full locale database or the C++
  facet implementation.

References: Microsoft Learn [localeconv](https://learn.microsoft.com/en-us/cpp/c-runtime-library/reference/localeconv),
[setlocale](https://learn.microsoft.com/en-us/cpp/c-runtime-library/reference/setlocale-wsetlocale),
[_configthreadlocale](https://learn.microsoft.com/en-us/cpp/c-runtime-library/reference/configthreadlocale),
[__pctype_func](https://learn.microsoft.com/en-us/cpp/c-runtime-library/pctype-func).
