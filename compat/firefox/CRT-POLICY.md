# Win64 CRT failure-handler ownership

The signed MSVCP140 import uses the **runtime** API contract for
_set_new_handler, not the heap DLL. The previous pointer is returned by
value. A null registration restores the default; non-null targets must
pass the process' live guard on installation and on every call. No guest
function runs in supervisor mode.

* The namespace routes the original string/heap and path services through
  the policy. Without a handler, the baseline return and errno rules remain.
  _callnewh explicitly dispatches a registered handler, including when
  malloc new-mode is off. Its result is a normalized retry/decline bit.
* True heap exhaustion in new-mode defers ENOMEM until the handler declines.
  On retry, the service reruns the real allocator with its saved register
  arguments and revalidates guest strings after any modifications. This
  covers malloc, calloc, realloc, _wcsdup, _wgetcwd and _wfullpath. Zero-size
  free on realloc, size overflow, invalid blocks, and native Rtl*Heap calls
  are not treated as retryable accidents.
* A handler can replace itself. More than sixteen consecutively unsuccessful
  retries stops service; it never reports a successful allocation. The
  guarded initializer bridge also enforces an independent depth limit.
  Exception propagation remains owned by the loader; no C++ throw is
  suppressed. A pending handler is not a successful completed call.

Test: sh compat/firefox/test_crtpolicy.sh /path/to/verified/core
The host suite uses the real KamenOS heap, exercises complete exhaustion,
nested handler frames, actual free inside a pending call, subsequent
allocation, preserved errno, termination of repeated failures and a
denied target. Synthetic guest returns test the continuation plumbing,
not execution of Microsoft's DLL code.

[Registration](https://learn.microsoft.com/cpp/c-runtime-library/reference/set-new-handler)
[Explicit invocation](https://learn.microsoft.com/cpp/c-runtime-library/reference/callnewh)
[Allocation mode](https://learn.microsoft.com/cpp/c-runtime-library/reference/set-new-mode)
