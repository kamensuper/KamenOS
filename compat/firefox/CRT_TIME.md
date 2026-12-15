# CRT time facets, C locale

Eight normal API-set imports of the pinned msvcp140.dll now have a process-local implementation. This does not start Firefox. The existing mozglue _time64 provider remains unchanged.

* _Getdays, _Getmonths and their _W_ variants return independently allocated short/long day and month name pairs. _Gettnames and _W_Gettnames return independent, opaque C-locale data snapshots. All six use the same guest process heap as the current UCRT free implementation, not a native allocation masquerading as a guest pointer. A snapshot contains no pointer or executable data. Only a live, exact snapshot, or NULL for the current C locale, is accepted by the formatters.
* _Strftime and _Wcsftime take the x64 ABI five-argument frame and a nine-int tm. They format the Gregorian C locale, including ISO week-years, padding and compound forms, into 8-bit or UTF-16 guest memory without a host clock, locale or formatter. The profile uses the fixed guest offset already used by _time64. It has no daylight-saving rules or named time-zone database. The opaque time vector is a private contract between this implementation's matching entry points, not another runtime's native locale layout.
* Format and result including terminators are each bounded to 65,536 units per call. The formatter stages its output, rejects malformed or inaccessible guest frames and updates CRT errno for invalid fields, capacity errors or allocation failures without touching Win32 LastError. Extended locale forms are invariant. No non-C locale promises or invalid-parameter callbacks are implied.
* No additional virtual address reservation is needed. All returned strings and snapshots are guest-owned and must be freed by the caller.

Run from source root:

```sh
sh compat/firefox/test_crttime.sh /path/to/verified-closure
```

The test hashes the five images, inspects all 806 ordinary import records without mutating their IAT, and calls the real formatter in the production VM/heap harness under normal and ASan/UBSan builds. It differentially checks the first and last seven dates of every year from 2000 to 2399 against the host C library's common ISO-week directives. The comparison oracle is confined to the host test. No PE is executed by these tests.

References: [Microsoft STL time facet](https://github.com/microsoft/STL/blob/main/stl/inc/xloctime), [Microsoft STL locale ABI](https://github.com/microsoft/STL/blob/main/stl/inc/xlocinfo), [Microsoft strftime reference](https://learn.microsoft.com/cpp/c-runtime-library/reference/strftime-wcsftime-strftime-l-wcsftime-l).
