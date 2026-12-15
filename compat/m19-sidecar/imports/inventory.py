#!/usr/bin/env python3
"""Offline Firefox 157.0 x64 en-US import inventory, never browser execution."""
from argparse import ArgumentParser
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
BASE = HERE.parents[2]
sys.path[:0] = [str(BASE / 'compat' / d) for d in ('firefox-acceptance', 'gdi', 'tests')]
import prepare
from prepare import require
import launch_graph
import firefox_imports
from surface_imports import VerifiedImports

BASELINE = 'a27f3a930d1dd6ef671d34c9a9d37f27dd81d4bb'
PROFILES = {
    'fa9104f207198a4a8c506fcea27e874e2258e10c6fb852d0b5c4efce8ff8a320': 'firefox-m18',
    '73986cb84cac6a3b2418b60804ca0d049cfa465fc659a91094c067f714419277': 'M19-Launcher-Route',
}
EXTRA = ('nss3.dll', 'gkcodecs.dll', 'lgpllibs.dll')
POLICY = {
    ('kernel32.dll', 'CreateProcessW'): (0x352, 'No child role; well-formed request blocked (367).'),
    ('kernel32.dll', 'WriteProcessMemory'): (0x32f, 'EXE-only explicit refusal.'),
    ('kernel32.dll', 'CreateRemoteThread'): (0x338, 'EXE-only explicit refusal.'),
}
DESKTOP = set('''RegisterClassW RegisterClassExW CreateWindowExW ShowWindow UpdateWindow
    GetMessageW PeekMessageW TranslateMessage DispatchMessageW DefWindowProcW
    MsgWaitForMultipleObjectsEx GetQueueStatus SetWindowPos GetClientRect InvalidateRect
    BeginPaint EndPaint GetDC ReleaseDC GetDeviceCaps CreateCompatibleDC CreateDIBSection
    SelectObject BitBlt StretchDIBits GdiFlush CreateFontIndirectW GetTextMetricsW
    GetGlyphIndicesW GetGlyphOutlineW ExtTextOutW GetFontData'''.split())
EARLY = set('''GetCommandLineW GetFileSizeEx GetFullPathNameW GetFinalPathNameByHandleW
    GetModuleFileNameW GetDpiForMonitor GetScaleFactorForMonitor WICConvertBitmapSource
    InitializeConditionVariable InitializeCriticalSection InitializeCriticalSectionAndSpinCount
    InitializeSRWLock AcquireSRWLockShared ReleaseSRWLockShared TryAcquireSRWLockShared
    TryEnterCriticalSection InitOnceBeginInitialize InitOnceComplete WaitForMultipleObjects
    ResetEvent GetEnvironmentVariableA GetFileVersionInfoSizeW GetFileVersionInfoW VerQueryValueW'''.split())

# Tested implementation scope; a positive lookup is NOT a successful call.
# Only reviewed operations are labeled bounded. Keep the others unverified.
BEHAVIOR = {}
def reviewed(dll, symbols, description):
    for name in symbols.split():
        BEHAVIOR[dll, name] = description


K = 'kernel32.dll'
reviewed(K, 'GetCurrentProcess GetCurrentProcessId GetCurrentThread GetCurrentThreadId '
         'GetLastError SetLastError TlsAlloc TlsFree TlsGetValue TlsSetValue',
         'kernel/kwin_process.c: guest process/thread, TEB and bounded TLS slots.')
reviewed(K, 'LoadLibraryExA LoadLibraryExW LoadLibraryW FreeLibrary GetProcAddress '
         'GetModuleHandleA GetModuleHandleW GetModuleHandleExW GetModuleFileNameA GetModuleFileNameW',
         'compat/dll/kwin_dll.c: private registry only; cannot introduce arbitrary new DLLs.')
reviewed(K, 'CreateFileW ReadFile GetFileAttributesW GetFileAttributesExW GetFileInformationByHandle '
         'GetFileInformationByHandleEx SetFilePointerEx GetFileType GetStdHandle SetStdHandle',
         'kwin_ff_identity.c + kwin_ff_scratch.c: read-only install and bounded process-local files.')
reviewed(K, 'WriteFile SetEndOfFile FlushFileBuffers MoveFileExW',
         'kwin_ff_scratch.c: private scratch volume, not arbitrary disk access.')
reviewed(K, 'OpenProcess GetExitCodeProcess TerminateProcess',
         'kwin_ff_job.c: current process only; no foreign process authority.')
reviewed(K, 'GetSystemTime GetSystemTimeAsFileTime GetTickCount GetTickCount64 '
         'SystemTimeToFileTime QueryPerformanceCounter QueryPerformanceFrequency',
         'kernel/kwin_time.c + compat/wintime: guest clock and calendar.')
reviewed(K, 'VirtualAlloc VirtualFree VirtualProtect VirtualQuery HeapAlloc HeapFree GetProcessHeap',
         'kernel/kwin_memory.c: private guest mappings and heap; not dynamic-code permission.')
reviewed(K, 'IsDebuggerPresent OutputDebugStringA',
         'kernel/kwin_diagnostics.c: isolated, no debugger; no host logging.')
reviewed(K, 'EnterCriticalSection LeaveCriticalSection DeleteCriticalSection InitializeCriticalSectionEx',
         'kwin_ff_cs.c: checked guest critical-section state.')
reviewed(K, 'AcquireSRWLockExclusive ReleaseSRWLockExclusive SleepConditionVariableSRW '
         'WakeAllConditionVariable WakeConditionVariable',
         'kwin_ff_srw.c: bounded SRW and condition variables.')
reviewed('api-ms-win-core-synch-l1-2-0.dll', 'WaitOnAddress WakeByAddressSingle WakeByAddressAll',
         'kwin_ff_srw.c: process-local wait addresses.')
reviewed(K, 'CloseHandle CreateEventW SetEvent DuplicateHandle SetHandleInformation',
         'kwin_ff_handles.c: private typed handle broker.')
reviewed('ole32.dll', 'CoInitialize CoInitializeEx CoUninitialize',
         'kernel/kwin_winrt.c: primary COM apartment only.')
reviewed('shell32.dll', 'SHGetFolderPathW SHGetKnownFolderPath',
         'kwin_ff_folders.c: guest profile paths; not a dynamic-call grant.')
reviewed('winmm.dll', 'timeBeginPeriod timeEndPeriod timeGetTime',
         'kwin_ff_winmm.h: private timer resolution and multimedia clock.')
NEGATIVE = {
    (K, 'AttachConsole'): 'kwin_crtio.c: guest has no console; returns false.',
    (K, 'GetCurrentPackageFullName'): 'kwin_ff_bootstrap.c: no AppX package (15700 on a valid query).',
    ('ole32.dll', 'CoCreateInstance'): 'kernel/kwin_winrt.c: empty COM catalogue; no class activation.',
    ('api-ms-win-core-winrt-l1-1-0.dll', 'RoGetActivationFactory'):
        'kernel/kwin_winrt.c: no registered factory.',
}


class ExtraPE(VerifiedImports):
    """Extend the existing host readers ONLY to three more authenticated core DLLs.

    launch_graph.ReadOnlyPE's constructor assumes the five launcher identities.
    Here the full, pinned 73-file manifest authenticates the same in-memory
    bytes before any PE read. Reuse its section model and import/export methods.
    """
    def __init__(self, path, manifest):
        prepare.verify_tree(manifest)
        require(path.name in EXTRA, 'unexpected additional dependency')
        prepare.regular(path, 256 * 1024**2)
        self.data = path.read_bytes()
        require(sha256(self.data).hexdigest() == manifest[path.name], 'dependency digest changed')
        pe, = self.n('I', 60)
        self.opt = pe + 24
        require(self.data[pe:pe+6] == b'PE\0\0\x64\x86' and self.n('H', self.opt) == (0x20b,),
                'expected AMD64 PE32+')
        head = self.opt + self.n('H', self.opt-4)[0]
        self.sections = []
        for i in range(self.n('H', self.opt-18)[0]):
            v, first, raw, disk = self.n('IIII', head+40*i+8)
            flags, = self.n('I', head+40*i+36)
            self.sections.append((first, v, raw, disk, flags))


def checked_images(core):
    manifest = prepare.authenticate(core)
    dependencies = set(prepare.LAUNCHER_CLOSURE) | set(EXTRA) | {'xul.dll'}
    imports, exports, closure = {}, {}, []
    for name in [*prepare.LAUNCHER_CLOSURE, *EXTRA, 'xul.dll']:
        path = core / name
        pe = ExtraPE(path, manifest) if name in EXTRA else VerifiedImports(path)
        require(sha256(pe.data).hexdigest() == manifest[name], 'identity changed: '+name)
        other = firefox_imports.inspect_pe(pe.data)
        require(other is not None, 'wrong architecture')
        for kind in ('normal', 'delay'):
            rows = list(pe.entries(kind == 'delay'))
            require(sorted('!'.join(pair) for pair in rows) == other[kind],
                    'independent readers disagree: '+name+' '+kind)
            require(all(dll not in manifest or dll in dependencies for dll, _ in rows)
                    or name not in EXTRA + ('xul.dll',) or kind == 'delay',
                    're-audit ordinary dependency closure')
            imports[name, kind] = rows
        if name != 'xul.dll':
            exports[name] = pe.exports()
            require(all(sym in other['exports'] and other['exports'][sym] is None
                        for sym in exports[name]), 'export readers disagree')
        if name in prepare.LAUNCHER_CLOSURE:
            closure.append(pe.data)
    for kind, count, modules, ordinals in (('normal', 1798, 32, 19), ('delay', 535, 37, 29)):
        rows = imports['xul.dll', kind]
        require(len(rows) == count and len({d for d, n in rows}) == modules and
                sum(n.startswith('#') for d, n in rows) == ordinals, 'wrong XUL '+kind+' table')
    return imports, exports, b''.join(closure)


def expected_roles(root):
    """Read the actual EXE and mozglue macro tables, including module boundaries."""
    want = {}
    ordinary = {}
    for image, short, count, api_count in (('firefox.exe','main',324,236), ('mozglue.dll','moz',235,186)):
        s = (root / f'compat/firefox/kwin_ff_{short}_imports.inc').read_text('ascii')
        dlls = [dll for dll, n in re.findall(r'\{"([^"]+)",0x[0-9a-f]+,(\d+),\d+\}', s.split('#elif')[0])
                for _ in range(int(n))]
        names = re.findall(r'^\s*(API|LOCAL)\("([^"]+)",(0x[0-9a-f]+|\d+)', s, re.M)
        require(len(dlls) == len(names) == count and sum(k == 'API' for k,n,o in names) == api_count,
                'wrong M18 launcher contract table')
        ordinary[image] = [(d, n) for d, (_,n,_) in zip(dlls, names)]
        for dll, (kind, name, op) in zip(dlls, names):
            if kind == 'API':
                require(int(op,0) == want.setdefault((dll,name), int(op,0)) != 0,
                        'inconsistent typed role')
    require(len(want) == 391 and set(want) - launch_graph.providers(True,True) == set(POLICY),
            'review launcher role coverage')
    return want, ordinary

def native_sources():
    ff = ('ff_handles version ntstrings ff_directories ff_wait ff_pool ff_thread ff_job ff_token '
          'ff_policy ff_unwind ff_identity ff_filemeta ff_find ff_scratch ff_srw ff_cs ff_personality '
          'ff_registry ff_search ff_bootstrap ff_local crtstrings crtconvert crtargs crttrans crtpolicy '
          'crtpath crtmath crtio crttime crtlocale crtfmt crtinit crtenv ff_sections ff_psapi ff_paths '
          'ff_query ff_folders ff_scratch_core crtcompute ff_live')
    kernel = 'userobjects nls winrt message topology diagnostics usage vm invoke process time static_tls pe'
    return ([f'compat/firefox/kwin_{name}.c' for name in ff.split()] +
            [f'kernel/kwin_{name}.c' for name in kernel.split()] +
            ['compat/apiset/kwin_apiset.c','compat/dll/kwin_dll.c','compat/threads/kwin_threads.c'])


def build(root, binary, cc):
    profile = PROFILES.get(sha256((root/'compat/firefox/kwin_ff_exe.c').read_bytes()).hexdigest())
    require(profile, 'unrecognized launcher profile; review flags before comparing')
    flags = ['-std=gnu11', '-O1', '-Wall', '-Wextra', '-Werror', '-fno-pie', '-no-pie',
             '-ffunction-sections', '-fdata-sections', '-Wl,--gc-sections', '-DKWIN_VM_HOST_TEST',
             '-DKWIN_FF_EXE_ENABLED', '-DKWIN_FF_REGISTRY_LATE_ENABLED', '-DKWIN_FF_MOZ_ENABLED',
             '-DKWIN_FF_TRIO_ENABLED', '-DKWIN_FF_POOL_ENABLED', '-DKWIN_FF_WAIT_SCHEDULER',
             '-I.', '-Ikernel', '-I'+str(BASE/'vendor/bearssl/inc')]
    if profile == 'M19-Launcher-Route':
        flags += ['-DKWIN_FF_EVENTLOG_ENABLED', '-DKWIN_FF_TOKEN_EXTENDED', '-DKWIN_FF_PRIMARY_FX_ENABLED']
    subprocess.run([cc, *flags, HERE/'probe.c', HERE/'late_probe.c', *native_sources(),
                    '-lcrypto', '-o', binary], cwd=root, check=True)
    return profile


def owners(root):
    header = (root/'compat/firefox/kwin_ff_namespace.h').read_text('ascii')
    block = header.split('enum kwin_ff_owner {')[1].split('};')[0]
    # The flag set above enables both conditional owners (pool and thread).
    table = [None] + re.findall(r'FF_OWNER_(\w+)', block)
    require(len(table) == 48 and table[1] == 'CORE' and table[-1] == 'VERSION',
            'review namespace owner numbers')
    return table


def lookup(binary, root, requests, want, closure):
    keys = sorted(requests)
    require(all(d and s and '\t' not in d+s and '\n' not in d+s and '\0' not in d+s
                for d,s in keys), 'invalid symbol field')
    body = ''.join(f'{d}\t{s}\t{want.get((d,s),0)}\n' for d,s in keys).encode('ascii')
    mode = 'closure' if closure else 'independent'
    out = subprocess.run([binary, mode], input=closure+body, stdout=subprocess.PIPE,
                         check=True, timeout=60).stdout.decode('ascii')
    names = owners(root)
    results, gui = [], {}
    for line in out.splitlines():
        kind, a, b, c = line.split('\t')
        if kind == 'gui':
            require((a,b) not in gui, 'duplicate desktop contract')
            gui[a,b] = int(c)
        else:
            require(kind == 'result' and 0 <= int(c) < 0x400, 'invalid selector record')
            results.append((int(a), names[int(b)], int(c)))
    require(len(keys) == len(results), 'incomplete resolver output')
    return dict(zip(keys, results)), gui


def controls(root, binary, closure=b'', imports=None):
    """No synthetic PE. The negative names only query a real import service."""
    want, roles = expected_roles(root)
    oracle = launch_graph.providers(True, True)
    sentinels = {(K,'getcurrentprocessid'), (K,'#14'), ('user32.dll','GetCurrentProcessId'),
                 ('api-ms-win-core-processthreads-l1-1-9.dll','GetCurrentProcessId')}
    keys = set(want) | oracle | sentinels
    if imports:
        for image, expected in roles.items():
            require(expected == imports[image, 'normal'], 'launcher descriptor order mismatch')
        keys.update(pair for group in imports.values() for pair in group
                    if pair[0] not in prepare.LAUNCHER_CLOSURE and pair[0] not in EXTRA)
    resolved, gui = lookup(binary, root, keys, want, closure)
    require(all(resolved[key] == (0,None,0) for key in sentinels), 'negative import control resolved')
    require(resolved[K,'GetCurrentProcessId'] == (0x200,'CORE',0), 'wrong positive control')
    require(gui['user32.dll','PeekMessageW'] == 0x107 and gui['gdi32.dll','BitBlt'] == 0x1b4,
            'missing desktop contracts')
    if closure:
        require(all(resolved[pair][0] and resolved[pair][1] for pair in oracle),
                'acceptance oracle name did not resolve')
        require(all(resolved[pair] == (opcode,None,0) for pair,(opcode,_) in POLICY.items()),
                'policy endpoint mismatch')
        # Validate all ordinary references of the authentic control graph;
        # names and opcodes are not claims of successful API behavior.
        counts = Counter()
        for module in prepare.LAUNCHER_CLOSURE:
            for pair in imports[module,'normal']:
                if pair[0] in prepare.LAUNCHER_CLOSURE:
                    counts['bundled'] += 1
                else:
                    require(resolved[pair][0] != 0, 'unresolved control import')
                    counts['denial' if pair in POLICY else 'provider'] += 1
        require(counts == {'bundled':160, 'provider':643, 'denial':3}, 'unexpected control accounting')
    return resolved, gui


def classify(pair, entries, desktop, exports):
    dll, name = pair
    if dll in exports:
        require(name in exports[dll], 'missing bundled export '+dll+'!'+name)
        export_kind, _ = exports[dll][name]
        status = 'bundled-not-staged' if dll in EXTRA else 'bundled-five'
        return dict(route=status, behavior='nonforwarded-'+export_kind)
    op, owner, late = entries[pair]
    ui = desktop.get(pair)
    if pair in POLICY:
        require(op == POLICY[pair][0] and not owner and not late, 'bad policy binding')
        return dict(route='policy-denial', behavior='intentional-refusal', selector=hex(op),
                    note=POLICY[pair][1])
    require(not op or owner, 'non-policy selector without owner')
    if not (op or late or ui):
        return dict(route='missing', behavior='no-exact-provider')
    route = 'ordinary' if op else ('late-only' if late else 'desktop-only')
    result = dict(route=route, behavior='unverified')
    if op:
        result.update(selector=hex(op), owner=owner)
    if late:
        result['late_selector'] = hex(late)
    if ui:
        result['desktop_selector'] = hex(ui)
        result['note'] = 'Optional desktop contract only; no signed Gecko route.'
    if pair in NEGATIVE:
        result.update(behavior='negative-result', note=NEGATIVE[pair])
    elif pair in BEHAVIOR:
        result.update(behavior='bounded-implementation', note=BEHAVIOR[pair])
    return result


def priority(row):
    """Structural triage only. Numeric order is not a trace or a call prediction."""
    kind, route, name = row['table'], row['route'], row['name']
    if route == 'policy-denial':
        return 'P8-preserve-policy'
    if kind == 'normal':
        if route == 'bundled-not-staged':
            return 'P0-private-graph'
        if route in {'missing','late-only','desktop-only'}:
            if name in EARLY or row.get('also_needed_by'):
                return 'P1-ordinary-shared-or-startup'
            if route != 'missing' or row.get('other_contracts'):
                return 'P2-ordinary-route-review'
            return 'P3-ordinary-other'
        if route == 'ordinary':
            return 'P4-ordinary-behavior-review'
        return 'P9-existing-export'
    return 'P5-delay-local-page' if name in DESKTOP else 'P6-delay-other'


def census(imports, exports, entries, gui):
    peers, usages = defaultdict(set), defaultdict(set)
    for (dll, name), (op, owner, _) in entries.items():
        if op and owner and not name.startswith('#'):
            peers[name].add(dll)
    for module in ('xul.dll', *EXTRA):
        for pair in imports[module,'normal']:
            usages[pair].add(module)
    rows, summary = [], {}
    for module in ('xul.dll', *EXTRA):
        summary[module] = {}
        for table in ('normal', 'delay'):
            counts, state, gaps = Counter(), Counter(), Counter()
            group = imports[module, table]
            for i, pair in enumerate(group):
                dll, name = pair
                info = classify(pair, entries, gui, exports)
                row = dict(image=module, table=table, index=i, dll=dll, name=name, **info)
                if info['route'] == 'missing':
                    gaps[dll] += 1
                    if peers[name]:
                        row['other_contracts'] = sorted(peers[name] - {dll})
                if table == 'normal' and len(usages[pair]) > 1:
                    row['also_needed_by'] = sorted(usages[pair] - {module})
                row['rank'] = priority(row)
                rows.append(row)
                counts[info['route']] += 1
                state[info['behavior']] += 1
            summary[module][table] = dict(
                entries=len(group), unique_pairs=len(set(group)), modules=len({d for d,_ in group}),
                ordinals=sum(s.startswith('#') for _,s in group), routes=dict(counts),
                behavior=dict(state), missing_by_module=dict(gaps.most_common()))
    rows.sort(key=lambda r: (r['rank'], -len(r.get('also_needed_by', [])),
                             r['image'] != 'xul.dll', r['image'], r['index']))
    return summary, rows

def main():
    parser = ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--core', type=Path, help='unmodified 73-file Firefox 157.0 win64 en-US core')
    mode.add_argument('--self-test', action='store_true', help='provider checks without private inputs')
    parser.add_argument('--release', type=Path, help='also verify local Mozilla release checksums and signature')
    parser.add_argument('--source', type=Path, default=BASE, help='provider source tree; default: this checkout')
    parser.add_argument('--cc', default='cc')
    parser.add_argument('--summary', action='store_true', help='omit per-symbol rows')
    args = parser.parse_args()
    root = args.source.resolve()
    if args.release:
        require(args.core, '--release requires --core')
        prepare.verify_signed(args.release)
    if args.core:
        imports, exports, closure = checked_images(args.core)
    else:
        imports, exports, closure = None, None, b''
    with tempfile.TemporaryDirectory(prefix='m19-census-') as work:
        binary = Path(work)/'probe'
        profile = build(root, binary, args.cc)
        entries, gui = controls(root, binary, closure, imports)
    report = dict(schema=1, profile=profile, baseline=BASELINE,
                  scope='Host lookups only; no PE execution, admission, binding or GUI activation.',
                  launcher_roles_checked=391, desktop_contracts=len(gui))
    if args.core:
        summary, rows = census(imports, exports, entries, gui)
        report.update(core_manifest_sha256=prepare.TREE, xul_sha256=prepare.XUL,
                      release_signature_checked=bool(args.release), scheduled_oracle_pairs=523,
                      launcher_reference_counts=dict(bundled=160, providers=643, policy=3),
                      summary=summary, ranked_rows_sha256=sha256(json.dumps(
                          rows, sort_keys=True, separators=(',',':')).encode()).hexdigest())
        if not args.summary:
            report['rows'] = rows
    else:
        report.update(mode='independent controls only; no XUL inventory',
                      independent_route_hits=sum(bool(r[0]) for r in entries.values()))
    print(json.dumps(report, indent=2, sort_keys=True))


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, struct.error, subprocess.SubprocessError) as error:
        sys.exit(f'M19 inventory rejected: {error}')
