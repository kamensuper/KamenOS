# USER32 lab

The Windows app imports ordinary Win32 functions. The current import list
and argument counts are in `kernel/win_user32.h`. The app has its own class,
window, timer and message state. KamenOS supplies the native client surfaces,
window manager and input devices. No guest code runs at kernel privilege.

## Fast tests

From the project root:

    make -C compat/user32 check
    make -C compat/user32 sanitize

The host checks use the real USER32 and VM code with simulated RAM, CPU
registers, clock and WM. They cover Win64 structure offsets, independent
guest mappings, failure propagation, non-executable callbacks, stale handles,
class ownership, filtering, timers, damage, input, close/quit ordering, object
limits, monitor re-entry, HWND property replacement and cleanup, display
ABI sizes, aliased RECT operations, current/new queue state, filtered
peeks, input masks, finite waits crossing 32-bit uptime wrap, and 20,000
deterministic malformed calls. The second runs the same test
under AddressSanitizer and UndefinedBehaviorSanitizer. LSan is opt-in via
`DETECT_LEAKS=1` because ptrace sandboxes may block it; the test also checks its
own allocation balance. Neither target executes an EXE.

## Nested callback and recovery test (optional)

In addition to KamenOS's normal ISO build dependencies, install Python 3.9+,
MinGW-w64 x64 GCC with Windows headers/import libraries, and QEMU x86-64 with
TCG and PNG support. No hardware disks, network adapter, or KVM are used.
From the root choose **one** of these, with a new output directory:

```sh
# BIOS only
python3 -B compat/user32/lifecycle.py --out build/lifecycle-bios

# Both boots from the same disposable diagnostic ISO
python3 -B compat/user32/lifecycle.py --out build/lifecycle-both --both \
  --ovmf-code /usr/share/OVMF/OVMF_CODE_4M.fd \
  --ovmf-vars /usr/share/OVMF/OVMF_VARS_4M.fd
```

With only the OVMF options the runner tests UEFI only. The runner compiles
three variants of `lifecycle.c` from source. It checks each PE's sections and
case-specific import set. These are ordinary GUI EXEs, not private syscalls.
In a temporary source copy the runner substitutes test inputs and timeout
budgets in the existing GUI gate. The production tree, ISO and loader are
not replaced. The runner fails if the expected reference gate has changed.
It needs about 400 MiB of temporary disk and a 384 MiB guest. Reserve room for
the normal host compiler and QEMU too.

Each boot runs four isolated processes, in this order:

1. **Normal.** A guest rejects WM_NCCREATE, rejects WM_CREATE, destroys
   itself during construction, then creates a replacement. Three actual
   WNDPROC callbacks nest inside CreateWindowExW. The app checks live
   desktop metrics, registered messages and named properties. A nested
   EnumDisplayMonitors callback modifies its own writable rectangle then
   cancels; the original callback must still see the actual full screen.
   The fixture compares the primary display's width, height and work area
   across the Win32 monitor, metric and device-mode paths. The queue test
   verifies a timed wait and posted messages without consuming them. The
   runner then supplies one real click and one Space keystroke via QMP;
   both press and release must wake the ordinary Win32 message pump.
   A timer enters guest code,
   a synchronous UpdateWindow repaints only a stripe, and GetPixel verifies
   both sides of the clip. Destruction and class unregistration complete
   before exit 42.
2. **Timeout.** A second guest waits in WM_CREATE with a native window and a
   DC still live. The independent watchdog must stop it with KWIN_TIMEOUT.
3. **Early exit.** A third guest exits directly from WM_CREATE at depth one
   with a DC still live. The expected Windows exit code is 67.
4. **Recovery.** The full first test runs again in the same boot. Any old
   session or continuation that blocks a fresh launch is a failure. The
   runner then opens the native KamenOS terminal and requests poweroff.

Inspect `serial.log`, `report.json`, and `desktop.png` in the output (per
firmware if testing both). The EXE hashes, ISO hash and executable fixture
source hash are recorded. The temporary ISO and working copy are discarded.
This is a distinct, purpose-built test image, not the retail or viewer ISO.

## Queue wait contract

The no-handle overloads of MsgWaitForMultipleObjectsEx and
MsgWaitForMultipleObjects are implemented against the actual per-process
message queue. The desktop pump is retried by the existing IRQ-aware wait
loop; one finite timeout spans all retries. A zero timeout never sleeps.
INFINITE is still subject to the outer lab watchdog. The queue can wake on
native keyboard and pointer events, posted messages and quit, dirty windows,
or due timers. MWMO_INPUTAVAILABLE sees already-observed messages, including
those left by PeekMessageW(PM_NOREMOVE). GetQueueStatus returns current
types in the high word and newly queued types in the low word. GetInputState
checks pending keyboard and pointer buttons. Internal tags never enter MSG.

This is the single-thread, zero-object wait shape used in Mozilla's
[Windows event loop](https://github.com/mozilla-firefox/firefox/blob/main/widget/windows/nsAppShell.cpp)
and [WinUtils::WaitForMessage](https://github.com/mozilla-firefox/firefox/blob/main/widget/windows/WinUtils.cpp).
The test is a separate, original MinGW program, **not** a Firefox execution.
Handle arrays, APC/alertable waits, raw input, touch and cross-thread
SendMessage are outside this profile; a nonempty object wait or requested
APC support explicitly fails rather than appearing to succeed. Flag-only
mask bits for unavailable input devices never signal. The isolated thread
and process tests are not silently shared with the GUI dispatcher.

## Display and property scope

The display API snapshots the live KamenOS desktop rather than shipping a
fixed resolution. There is one primary framebuffer and one current 32-bit
mode. MonitorFromPoint takes a by-value, packed Win64 POINT. The two
GetMonitorInfo variants honor 40-, 72- and 104-byte layouts. GetSystemMetrics
reports the supported native screen, work area, mouse, cursor and frame
measurements and returns zero for unknown indices. SystemParametersInfo
implements read-only SPI_GETWORKAREA. EnumDisplayDevicesW emits the adapter
and its one attached monitor without a synthetic registry path or hardware
ID. EnumDisplaySettingsW and its Ex variant support index 0 and
ENUM_CURRENT_SETTINGS, zero flags only. No mode setting, PnP, registry,
refresh-rate claims, secondary display or hardware control.

EnumDisplayMonitors supports NULL HDC and an optional screen-space clip.
The clip selects the monitor; its callback receives the full monitor RECT.
A separate writable, non-executable guest scratch page gives each callback
depth an independent 16-byte copy. The kernel never reads trusted geometry
back from these guest copies. HDC-based enumeration is not implemented.

Window properties are scoped to this process and each live HWND, with 32
total keys and 32 named message registrations per process. Names are up to
255 UTF-16 code units; case folding is ASCII only. Global atoms, system-wide
message registrations and foreign HWNDs are unsupported. Property data is
opaque. WM_NCDESTROY may still get/remove it; unremoved keys disappear at
final teardown. The ten RECT helpers copy inputs before writing so in-place
transforms and intersections are safe even with aliasing.

## Boundary and limits

- All guest addresses go through the checked VM copier. Window and DC tokens
  are not kernel addresses. Before a callback, both USER32 and the trap
  boundary verify that the target is executable in the guest.
- Eight top-level windows, sixteen local classes, a 64-entry posted-message
  queue, sixteen timers, 32 synchronous continuation frames and bounded
  UTF-16 strings. No cross-process messages, child controls, menus, IME,
  general Win32 resources or shell services.
- Each create has a slot in a guest RW, non-executable page for CREATESTRUCTW.
  The kernel never trusts its contents. A separate RX return gate and
  checked Win64 home area handle nested, synchronous creation, destruction
  and UpdateWindow calls. A continuation must match this VM, its exact
  return gate, the saved guest stack position and the original guest return
  address. Process teardown discards all pending frames after normal exit,
  fault or timeout.
- The damage model uses one conservative bounding rectangle, not arbitrary
  regions. BeginPaint limits the DC to that rectangle. Sizes are client
  pixels. Keyboard layout translation happens in the native backend; this
  profile does not emulate system-wide keyboard state or global hooks.
- GetMessage waits are bounded by the outer diagnostic watchdog. Timers and
  callbacks run only through the guest event pump. This is not a general
  Windows process scheduler or a claim that Firefox runs.

## ABI references

Microsoft Learn:
[GetMessageW](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-getmessagew),
[CreateWindowExW](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-createwindowexw),
[DestroyWindow](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-destroywindow),
[BeginPaint](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-beginpaint),
[MonitorEnumProc](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nc-winuser-monitorenumproc),
[GetMonitorInfoW](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-getmonitorinfow),
[EnumDisplaySettingsExW](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-enumdisplaysettingsexw),
[SetPropW](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-setpropw),
[GetQueueStatus](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-getqueuestatus),
[MsgWaitForMultipleObjectsEx](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-msgwaitformultipleobjectsex).

## Firefox-targeted USER32 window and station milestone

This tests the Win64 contract at the point where a browser event loop needs
a hidden window. **It does not run Firefox or xul.dll.** The offline BIOS
and OVMF harness above now uses M9's six-argument GUI gate. The fixture
exercises the following additional branches in the normal and recovery runs:

* Query the process's borrowed window station and thread desktop. Get the
  UTF-16 length, reject short buffers, then copy the complete station/desktop
  name and type. USER32 maps to per-session object IDs and supervisor thread
  IDs rather than host objects or untrusted TEB bytes.
* Probe a class, register it, read it back, and create a 10×10
  HWND_MESSAGE. This mirrors the public Win32 operations used by
  [Mozilla's event window](https://github.com/mozilla-firefox/firefox/blob/main/widget/windows/nsAppShell.cpp),
  not Mozilla code or a claim that Gecko executed. Post a registered message,
  wake the queue, peek, dispatch into CPL3, and destroy with a pending message.
  A message-only window does not allocate or expose a desktop surface, receive
  native focus/input or become visible. It consumes one of the eight HWND
  slots. No child controls or reparenting are supported.
* Query registered class attributes and find the hidden object through
  FindWindowExW, never FindWindowW. The ordered search models only this
  process's creation/activation order and direct desktop/message-only groups.
  The class name returned by GetClassInfoW uses a dedicated guest scratch
  slice; changes to the copy do not alter the registered class.

In the integrated Firefox build, only the three borrowed-object queries are
added to the exact-name provider registry by this patch. They cover literal
USER32 delay names in the authenticated launcher. No station/desktop creation,
ACL, input-ownership or SID information is simulated, and no existing
sandbox, guard, launch or callback check is bypassed. The name/type values
WinSta0, Default, WindowStation and Desktop describe only the local Win32
namespace. The GUI lab's window manager, user callbacks and dispatch are
separate from that pre-entry registry. The 806 ordinary imports are unaffected.

To verify actual delayed names as data and exercise the broker with sealed VMs
and simulated CPU registers, run from the project root (optionally include
the original xul.dll from the same signed release):

    python3 -B compat/user32/check_userobjects.py /path/to/verified-closure \
        --xul /path/to/core/xul.dll

The command checks the exact release hashes from firefox-acceptance, parses
only signed import records, and runs both normal and ASan/UBSan builds.
It does not distribute, execute or modify the input PEs.

Microsoft reference: [GetUserObjectInformationW](https://learn.microsoft.com/windows/win32/api/winuser/nf-winuser-getuserobjectinformationw),
[GetThreadDesktop](https://learn.microsoft.com/windows/win32/api/winuser/nf-winuser-getthreaddesktop),
[GetProcessWindowStation](https://learn.microsoft.com/windows/win32/api/winuser/nf-winuser-getprocesswindowstation),
[message-only windows](https://learn.microsoft.com/windows/win32/winmsg/window-features#message-only-windows),
[FindWindowExW](https://learn.microsoft.com/windows/win32/api/winuser/nf-winuser-findwindowexw).

## Win32 user locale (ordinary imports)

This profile installs one Win32 locale, en-US (LCID and LANGID 0x0409),
matching the NT strings provider's ANSI-1252 choice. This is not the host
locale or CRT setlocale. GetUserDefaultLCID, GetUserDefaultLangID and
GetUserDefaultLocaleName query the configured profile. The C++ runtime
can query numeric and text locale fields via GetLocaleInfoEx (default,
system-default and case-insensitive en-US only) and CPINFO for ANSI,
thread ANSI, OEM 437, US-ASCII or UTF-8. These are metadata queries, not
general conversion tables. Unsupported locale names, fields, flags and
code pages return errors rather than borrowing English data by accident.

    python3 -B compat/user32/check_nls.py /path/to/verified-closure

This checks exact ordinary import names across the pinned 806 entries and
runs normal and sanitized KamenOS provider tests. The GUI Windows fixture
above invokes these services in ring 3, not from host test code. This
additional phase changes the ordinary provider count independently of
the earlier delayed USER32 work. Neither result proves browser startup.

References: [GetUserDefaultLocaleName](https://learn.microsoft.com/windows/win32/api/winnls/nf-winnls-getuserdefaultlocalename),
[GetLocaleInfoEx](https://learn.microsoft.com/windows/win32/api/winnls/nf-winnls-getlocaleinfoex),
[GetCPInfo](https://learn.microsoft.com/windows/win32/api/winnls/nf-winnls-getcpinfo).

[EnumSystemLocalesEx](https://learn.microsoft.com/windows/win32/api/winnls/nf-winnls-enumsystemlocalesex)
enumerates this one specific Windows locale. Filters with no matching
installed locale invoke no callbacks. FALSE from a callback stops the
enumeration successfully. A caller must bind the image's admission
predicate with kwin_nls_guard after sealing the VM. No unapproved callback
is entered. This implementation permits up to eight nested calls on the
owner's primary thread and resumes only through the reserved guarded
return thunk. The CPL3 fixture tests its own verified text range, not a
Firefox image. Signed execution separately requires the launcher's live
target policy and process lifecycle to be installed.

### MSVCP wide-character operations

The same kernel32 module supports the three ordinary Win32 text operations
in the pinned MSVCP dependency. They have an explicit, limited repertoire:

* [GetStringTypeW](https://learn.microsoft.com/windows/win32/api/stringapiset/nf-stringapiset-getstringtypew)
  accepts CT_CTYPE1 for basic Latin, Latin-1 and Windows-1252 characters.
* [LCMapStringEx](https://learn.microsoft.com/windows/win32/api/winnls/nf-winnls-lcmapstringex)
  supports single-unit upper/lower mapping, including exact in-place casing.
  Expansion or ambiguous mappings (uppercase sharp s and micro sign),
  unsupported characters and title casing are rejected. LCMAP_SORTKEY
  sizes and outputs bytes, **not** WCHARs. Keys are process-profile data;
  do not persist or compare with those from a different operating system.
* [CompareStringEx](https://learn.microsoft.com/windows/win32/api/stringapiset/nf-stringapiset-comparestringex)
  compares the same keys: English letters, digits and spaces by primary
  weight, then lowercase before uppercase. Optional case suppression,
  printable ASCII symbol suppression and a bounded set of suppressed
  Latin diacritics are implemented. An unhandled weight (for example
  default apostrophe ordering) is an error, never a binary-order fallback.

These are not full Unicode or Windows NLS data tables. The invariant
locale is accepted for these limited transformations. Inputs are
bounded to 32,768 UTF-16 units. Versioned tables and custom sort handles
are unavailable. Counted strings can contain NUL; negative lengths scan
to a required terminator. Source snapshots, readable stack arguments and
destination permissions/aliases are checked before publishing results.
The host checks include shared section aliases and compare/sort-key
consistency. The CPL3 lifecycle test exercises all nine NLS imports and
emits LIFECYCLE-COLLATION-OK after the 9-argument Win64 calls succeed.

## WinRT references and primary apartment

    python3 -B compat/user32/check_winrt.py /path/to/verified-closure

The five pinned images have two ordinary WinRT imports (firefox.exe)
and delay-import CoInitializeEx and CoUninitialize in both firefox.exe
and mozglue.dll. The check covers all ordinary and all delayed OLE32
entries in those images. It does not enter Mozilla code. The CPL3 fixture
uses those exact API-set DLL names and CoInitialize: its temporary import
libraries are built by MinGW-w64 dlltool, not replacement DLLs.

WindowsCreateStringReference borrows the caller's UTF-16 buffer and
24-byte HSTRING_HEADER. The guest owns their lifetime; no copied string
or kernel pointer becomes a handle. Empty references return NULL. Inputs
are bounded at 65,535 code units. A checksum in the opaque header detects
accidental changes; it confers no authority. The provider rechecks access,
the trailing terminator and aliases on use.

The primary thread can nest compatible STA or MTA initializations; changing
the apartment before balanced uninitialization fails. No implicit apartment
exists. RoGetActivationFactory returns CO_E_NOTINITIALIZED before setup,
and REGDB_E_CLASSNOTREG for a valid requested class after setup: no WinRT
class servers are installed. It never returns a synthetic interface. This
is a reference-string and single-thread apartment subset, not COM security,
RPC, owned HSTRINGs, host registry access, or a full WinRT environment.

References: [WindowsCreateStringReference](https://learn.microsoft.com/windows/win32/api/winstring/nf-winstring-windowscreatestringreference),
[CoInitializeEx](https://learn.microsoft.com/windows/win32/api/combaseapi/nf-combaseapi-coinitializeex),
[CoUninitialize](https://learn.microsoft.com/windows/win32/api/combaseapi/nf-combaseapi-couninitialize),
[RoGetActivationFactory](https://learn.microsoft.com/windows/win32/api/roapi/nf-roapi-rogetactivationfactory).

## ANSI diagnostics

    python3 -B compat/user32/check_message.py /path/to/verified-closure

[FormatMessageA](https://learn.microsoft.com/windows/win32/api/winbase/nf-winbase-formatmessagea)
is an ordinary import through api-ms-win-core-localization-l1-2-0.dll in
mozglue and kernel32.dll in MSVCP. Both use the same checked 7-argument
bridge and KamenOS English message catalogue. Unknown identifiers and
uninstalled languages report errors; these are not Microsoft's resources.
Error strings can go to a caller buffer or a fixed, process-owned heap
block compatible with LocalFree. The GUI fixture tests allocation and frees
the result through the backing GetProcessHeap/HeapFree pair.

Supported templates are bounded NUL-terminated ANSI strings (up to 8,191
bytes), ordinary or suppressed line breaks, hard newline/tab escapes,
ignored inserts and numbered string or 32-bit integer inserts. The guest
can provide a Win64 argument array or a pointer to a guest va_list.
No guest format is interpreted by a host formatter. Intermediate line
widths, module resources, larger templates and unsupported insert formats
fail explicitly. Final buffers are capped at 64 KiB including the NUL.
This fixture does not exercise the browser or a host message resource.

## Processor topology and affinity

    python3 -B compat/user32/check_topology.py /path/to/verified-closure

[GetLogicalProcessorInformationEx](https://learn.microsoft.com/windows/win32/api/sysinfoapi/nf-sysinfoapi-getlogicalprocessorinformationex)
in MSVCP reports the booted profile's single active CPU, core, package,
NUMA node and processor group. Cache records come from guest CPUID 04H
or AMD's extended descriptors; no guessed cache sizes are substituted.
This is the uniprocessor Win10 profile, not a census of host hardware.
Unknown relationships, processor die/module queries and malformed or
unrepresentable cache descriptors are rejected. The checker injects known
CPUID records only in its host hardware model; the CPL3 fixture checks
real QEMU-provided descriptions through the official Win64 layouts.

[SetThreadAffinityMask](https://learn.microsoft.com/windows/win32/api/winbase/nf-winbase-setthreadaffinitymask)
in firefox.exe targets the primary thread's pseudo-handle. Only a
nonempty subset of the actual active processor mask is allowed. Process
and invalid handles are rejected. The separate worker-thread lab is not
mixed into this profile.

## Single-process times

    python3 -B compat/user32/check_usage.py /path/to/verified-closure

[GetProcessTimes](https://learn.microsoft.com/windows/win32/api/processthreadsapi/nf-processthreadsapi-getprocesstimes)
is an ordinary import through api-ms-win-core-processthreads-l1-1-0.dll in
mozglue. The single-CPU supervisor takes the creation timestamp at provider
construction from the same UTC clock as GetSystemTimeAsFileTime. The
optional sealed-VM gate bank accumulates user and kernel intervals from
the calibrated monotonic clock, excluding service HLT waits and time
outside the gate. Accounting is in microseconds at trap boundaries, returned
as FILETIME counts (100 ns units). This includes entry/exit overhead and is
not scheduler-wide accounting. Exit time is undefined for the living self;
we write zero. Other processes are not supported.

Scheduled entry must opt in explicitly with both the accounting bank
and kwin_enter_options.usage_process, pointing to the exact process
owning this relay. Its primary TEB and stack must match at entry. The
scheduler may alternate between that primary and its one prepared
worker only. An owner mismatch, cross-VM attempt, unexpected TEB/stack
or child-fault configuration fails closed. Time is summed for this
process, not attributed to an individual lane. FX snapshots and updates
stay disabled for scheduled invocations. The private pool fixture tests
scheduled accounting on both lanes under QEMU (see THREADPOOL.md).

The signed namespace consults the existing process-handle access broker.
An admitted nonscheduled caller must use the same provider's supervisor
bank in its kwin_enter_options.usage for every invocation and the matching
primary TEB. The service refuses snapshots outside a matching interrupted
frame. This does not admit any new program, change the leaf policy, or
enable a scheduler. The GUI fixture tests the ordinary kernel32 spelling,
pseudo-handle access, invalid destinations and increasing times around
window creation, input, timers, message dispatch and teardown. It is not
a Firefox run.

## Process-local diagnostic imports

    python3 -B compat/user32/check_diagnostics.py /path/to/verified-closure

The pinned launcher and mozglue import
[IsDebuggerPresent](https://learn.microsoft.com/windows/win32/api/debugapi/nf-debugapi-isdebuggerpresent);
mozglue also imports
[OutputDebugStringA](https://learn.microsoft.com/windows/win32/api/debugapi/nf-debugapi-outputdebugstringa).
These are the process-local Win32 interfaces, not an interface to a host
debugger. This profile starts private processes without an attached debugger
or system debug sink, and has no attach/detach implementation. The query
reads the supervisor-owned process state and rejects inconsistent PEB data.
A valid, terminated ANSI message (at most 65,535 bytes including the NUL)
has no output in this mode. This is the documented no-observer behavior
of a void function. An attached observer would require another delivery
path; this provider does not pretend one exists. Strings are not sent to
serial, files or host logs. The CPL3 fixture checks its unchanged last
error, and its runner rejects any private diagnostic text in the trace.
