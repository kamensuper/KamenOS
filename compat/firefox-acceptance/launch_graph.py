#!/usr/bin/env python3
"""Independent PE import-order and export-section accounting for the five pinned files.

This computes expected lookup *names and types* only, not service behavior.
The alignments and section conventions below apply to these exact trusted
digests only. Never feed random PE images into the compatibility test.
"""
from collections import Counter
import hashlib
import struct
import prepare
from prepare import require

BASES = dict(zip(prepare.LAUNCHER_CLOSURE,
                 (0x140000000, 0x180000000, 0x181000000, 0x182000000, 0x183000000)))

# Exact aliases supported by the audited KamenOS launcher, not a wildcard.
CONTRACTS = {
    'errorhandling-l1-1-0': 'GetLastError SetLastError',
    'heap-l1-1-0': 'GetProcessHeap HeapAlloc HeapFree',
    'libraryloader-l1-2-0': ('FreeLibrary GetModuleFileNameA GetModuleFileNameW GetModuleHandleA '
                             'GetModuleHandleExA GetModuleHandleExW GetModuleHandleW GetProcAddress '
                             'LoadLibraryExA LoadLibraryExW'),
    'libraryloader-l1-2-1': 'LoadLibraryW',
    'memory-l1-1-0': 'VirtualAlloc VirtualFree VirtualProtect VirtualQuery',
    'processthreads-l1-1-0': ('GetCurrentProcess GetCurrentProcessId GetCurrentThread GetCurrentThreadId '
                              'GetStartupInfoW GetThreadId TlsAlloc TlsFree TlsGetValue TlsSetValue'),
    'profile-l1-1-0': 'QueryPerformanceCounter QueryPerformanceFrequency',
    'sysinfo-l1-1-0': 'GetSystemTime GetSystemTimeAsFileTime GetTickCount GetTickCount64',
    'timezone-l1-1-0': 'SystemTimeToFileTime',
    'processenvironment-l1-1-0': 'SetEnvironmentVariableW',
    'string-l1-1-0': 'WideCharToMultiByte',
}
DIRECT = ('FreeEnvironmentStringsW GetCurrentDirectoryW GetEnvironmentStringsW GetEnvironmentVariableW '
          'GetProcessHeaps HeapDestroy ExpandEnvironmentStringsW MultiByteToWideChar')
NTSTR = ('RtlInitAnsiString RtlInitUnicodeString RtlCompareUnicodeString RtlEqualUnicodeString '
         'RtlDuplicateUnicodeString RtlFreeUnicodeString RtlAnsiStringToUnicodeString RtlCompareMemory '
         'RtlGetLastWin32Error RtlSetLastWin32Error memcmp memcpy memmove memset')
EXTRA = {
    'kernel32.dll': 'DuplicateHandle GetProcessHandleCount CreateEventW SetEvent SetHandleInformation CloseHandle GetWindowsDirectoryW GetSystemDirectoryW GetTempPathW',
    'ntdll.dll': 'NtClose NtDuplicateObject '+NTSTR,
    'api-ms-win-core-rtlsupport-l1-1-0.dll': 'RtlCompareMemory',
    'api-ms-win-core-handle-l1-1-0.dll': 'CloseHandle DuplicateHandle',
    'api-ms-win-core-version-l1-1-1.dll': 'GetFileVersionInfoSizeW GetFileVersionInfoW',
    'api-ms-win-core-version-l1-1-0.dll': 'VerQueryValueW',
}


PROFILE_ROUTES = {
    'api-ms-win-core-localization-l1-2-0.dll': 'FormatMessageA',
    'api-ms-win-core-winrt-string-l1-1-0.dll': 'WindowsCreateStringReference',
    'api-ms-win-core-winrt-l1-1-0.dll': 'RoGetActivationFactory',
    'kernel32.dll': ('DebugBreak WerRegisterRuntimeExceptionModule WerUnregisterRuntimeExceptionModule SetFileInformationByHandle SetFileTime SetUnhandledExceptionFilter IsDebuggerPresent GetProcessTimes FormatMessageA GetLogicalProcessorInformationEx SetThreadAffinityMask '
                     'AttachConsole GetStdHandle SetStdHandle GetFileType EnterCriticalSection LeaveCriticalSection '
                     'ReadFile SetFilePointerEx GetFileAttributesW GetFileAttributesExW '
                     'RtlCaptureStackBackTrace RtlLookupFunctionEntry RtlUnwindEx RtlUnwind RaiseException '
                     'GetUserDefaultLCID GetUserDefaultLangID GetUserDefaultLocaleName GetCPInfo GetLocaleInfoEx EnumSystemLocalesEx '
                     'GetStringTypeW LCMapStringEx CompareStringEx '
                     'InitializeCriticalSectionEx DeleteCriticalSection CreateFileW GetFileInformationByHandleEx GetFileInformationByHandle WaitForSingleObject '
                     'FindFirstFileExW FindNextFileW FindClose GetDiskFreeSpaceExW CreateFile2 '
                     'CreateDirectoryW RemoveDirectoryW DeleteFileW SetFileAttributesW '
                     'CreateHardLinkW CreateSymbolicLinkW CopyFile2 '
                     'WriteFile SetEndOfFile FlushFileBuffers MoveFileExW '
                     'AcquireSRWLockExclusive ReleaseSRWLockExclusive TryAcquireSRWLockExclusive '
                     'K32EnumProcessModules K32GetModuleInformation K32GetModuleFileNameExW K32GetModuleBaseNameW '
                     'CreateFileMappingA CreateFileMappingW MapViewOfFile UnmapViewOfFile '
                     'QueryFullProcessImageNameW IsWow64Process'),
    'shlwapi.dll': 'PathAppendW PathMatchSpecW PathRemoveFileSpecW',
    'api-ms-win-core-rtlsupport-l1-1-0.dll': 'RtlCaptureStackBackTrace RtlLookupFunctionEntry RtlAddFunctionTable RtlVirtualUnwind RtlCaptureContext',
    'api-ms-win-core-errorhandling-l1-1-0.dll': 'RaiseException',
    'api-ms-win-core-errorhandling-l1-1-1.dll': 'AddVectoredExceptionHandler RemoveVectoredExceptionHandler',
    'ntdll.dll': ('RtlCaptureStackBackTrace RtlLookupFunctionEntry RtlAddFunctionTable NtOpenFile NtQueryInformationProcess NtQueryObject NtMapViewOfSection NtUnmapViewOfSection RtlAcquireSRWLockExclusive RtlAcquireSRWLockShared RtlReleaseSRWLockExclusive '
                  'RtlReleaseSRWLockShared RtlAllocateHeap RtlReAllocateHeap RtlFreeHeap'),
    'api-ms-win-core-file-l1-1-0.dll': 'CreateFileW',
    'api-ms-win-core-processenvironment-l1-1-0.dll': 'SearchPathW',
    'api-ms-win-core-debug-l1-1-0.dll': 'IsDebuggerPresent OutputDebugStringA',
    'api-ms-win-core-memory-l1-1-0.dll': 'CreateFileMappingW MapViewOfFile UnmapViewOfFile',
    'api-ms-win-core-synch-l1-1-0.dll': ('EnterCriticalSection LeaveCriticalSection TryEnterCriticalSection '
                                        'InitializeCriticalSection InitializeCriticalSectionAndSpinCount '
                                        'InitializeCriticalSectionEx WaitForSingleObject AcquireSRWLockExclusive AcquireSRWLockShared '
                                        'ReleaseSRWLockExclusive ReleaseSRWLockShared TryAcquireSRWLockExclusive '
                                        'TryAcquireSRWLockShared InitializeSRWLock'),
    'api-ms-win-crt-string-l1-1-0.dll': ('_stricmp _wcsnicmp strcpy strlen towlower wcscpy wcscpy_s wcslen '
                                         'wcsncmp wcspbrk wcstok_s _wcsupr_s islower isxdigit strcmp strncmp '
                                         'strncpy strnlen tolower wcscat_s wcscmp wcsncpy wcsncpy_s isupper '
                                         '__strncnt wcsnlen isspace _wcsdup strcspn strcpy_s'),
    'api-ms-win-crt-runtime-l1-1-0.dll': ('_errno __p___argc __p___wargv _configure_wide_argv '
                                           '_configure_narrow_argv _getpid _initialize_wide_environment '
                                           '_initialize_narrow_environment _get_initial_wide_environment _set_app_type '
                                           '_initterm _initterm_e _initialize_onexit_table _register_onexit_function '
                                           '_execute_onexit_table _crt_atexit _register_thread_local_exe_atexit_callback _cexit '
                                           'terminate abort _exit exit _c_exit _seh_filter_exe _seh_filter_dll _set_new_handler'),
    'api-ms-win-crt-environment-l1-1-0.dll': '__p__environ getenv _wgetenv _putenv _wgetcwd',
    'api-ms-win-crt-stdio-l1-1-0.dll': ('__p__commode _set_fmode __stdio_common_vsprintf __stdio_common_vsprintf_s '
                                         '__stdio_common_vswprintf __stdio_common_vsnprintf_s __stdio_common_vsnwprintf_s '
                                         '__acrt_iob_func _fileno _get_osfhandle _wfopen _fsopen _wfsopen freopen '
                                         'fclose fflush _get_stream_buffer_pointers setvbuf fseek _fseeki64 fgetpos '
                                         'fsetpos fgetc fgetwc fread fgets ungetc ungetwc _write fputc fputwc fputs '
                                         'fwrite __stdio_common_vfprintf __stdio_common_vfwprintf_s'),
    'api-ms-win-crt-filesystem-l1-1-0.dll': '_lock_file _unlock_file _wfullpath _wchdir _wremove _wrmdir _wrename',
    'api-ms-win-crt-time-l1-1-0.dll': ('_time64 _Strftime _W_Getmonths _W_Getdays _Getmonths '
                                      '_Getdays _W_Gettnames _Wcsftime _Gettnames'),
    'api-ms-win-crt-utility-l1-1-0.dll': 'rand_s',
    'api-ms-win-crt-math-l1-1-0.dll': ('_dclass _fdclass _dsign _fdsign ceil ceilf copysign floor '
                                        'frexp ldexp nan nanf pow powf lgamma lgammal lgammaf log10 __setusermatherr'),
    'api-ms-win-crt-locale-l1-1-0.dll': ('_configthreadlocale localeconv ___lc_locale_name_func ___mb_cur_max_func '
                                          '___lc_codepage_func ___lc_collate_cp_func __pctype_func setlocale '
                                          '_lock_locales _unlock_locales _wsetlocale'),
    'api-ms-win-crt-convert-l1-1-0.dll': '_ltoa_s wcstoul _strtoui64 atoi strtol atol strtod strtof wcstod wcstof',
    'api-ms-win-crt-heap-l1-1-0.dll': '_set_new_mode _callnewh malloc calloc realloc free',
    'api-ms-win-core-psapi-l1-1-0.dll': 'K32EnumProcessModules',
}


PERSONALITY_ROUTES = {
    'kernel32.dll': 'GetVersionExW GetProductInfo VerifyVersionInfoW',
    'api-ms-win-core-sysinfo-l1-2-0.dll': 'VerSetConditionMask',
    'api-ms-win-core-processenvironment-l1-1-0.dll': 'GetEnvironmentVariableA',
}


REGISTRY_ROUTES = {
    'api-ms-win-core-registry-l1-1-0.dll': ('RegCloseKey RegCreateKeyExW RegGetValueW '
                                            'RegOpenKeyExW RegQueryValueExW RegSetValueExW'),
}


SEARCH_ROUTES = {
    'kernel32.dll': 'SetDefaultDllDirectories SetDllDirectoryW AreFileApisANSI',
}


BOOT_ROUTES = {
    'ntdll.dll': 'NtQueryVirtualMemory NtReadVirtualMemory RtlNtStatusToDosError RtlQueryPerformanceCounter',
    'kernel32.dll': ('ReadProcessMemory VirtualAllocEx VirtualFreeEx VirtualProtectEx IsBadReadPtr '
                     'GetSystemInfo GetNativeSystemInfo GetCurrentProcessorNumber FlushProcessWriteBuffers '
                     'RtlPcToFileHeader EncodePointer DecodePointer InitializeSListHead InterlockedPushEntrySList '
                     'InterlockedFlushSList GetCurrentPackageFullName LocalFree GetSystemTimePreciseAsFileTime '
                     'FlushInstructionCache'),
    'api-ms-win-core-sysinfo-l1-1-0.dll': 'GetSystemInfo',
    'api-ms-win-core-util-l1-1-0.dll': 'EncodePointer',
    'api-ms-win-core-interlocked-l1-1-0.dll': 'InitializeSListHead',
    'api-ms-win-core-heap-l2-1-0.dll': 'LocalFree',
    'api-ms-win-core-realtime-l1-1-0.dll': 'QueryUnbiasedInterruptTime',
    'api-ms-win-core-realtime-l1-1-1.dll': 'QueryUnbiasedInterruptTimePrecise',
    'api-ms-win-core-processthreads-l1-1-1.dll': 'FlushInstructionCache',
}


SYNC_ROUTES = {
    'kernel32.dll': ('CreateWaitableTimerExA CreateMutexW ReleaseMutex CreateSemaphoreExW '
                     'CreateEventExW WaitForSingleObjectEx Sleep CreateIoCompletionPort '
                     'PostQueuedCompletionStatus GetQueuedCompletionStatus GetExitCodeThread SwitchToThread'),
    'api-ms-win-core-synch-l1-1-0.dll': 'SetWaitableTimerEx',
    'api-ms-win-core-synch-l1-2-0.dll': 'Sleep',
}


LOCAL_ROUTES = {
    'kernel32.dll': 'FlsAlloc FlsFree FlsGetValue FlsSetValue InitOnceExecuteOnce',
    'api-ms-win-core-synch-l1-2-0.dll': 'InitOnceExecuteOnce',
    'ntdll.dll': 'RtlRunOnceInitialize RtlRunOnceExecuteOnce',
}


CV_ROUTES = {
    'kernel32.dll': 'SleepConditionVariableSRW WakeConditionVariable WakeAllConditionVariable',
    'api-ms-win-core-synch-l1-2-0.dll': ('WaitOnAddress WakeByAddressSingle WakeByAddressAll '
                                        'SleepConditionVariableSRW WakeAllConditionVariable'),
    'ntdll.dll': 'RtlSleepConditionVariableSRW RtlWakeAllConditionVariable',
}


JOB_ROUTES = {
    'kernel32.dll': ('CreateJobObjectW AssignProcessToJobObject SetInformationJobObject '
                     'QueryInformationJobObject TerminateJobObject OpenProcess '
                     'GetExitCodeProcess TerminateProcess InitializeProcThreadAttributeList '
                     'UpdateProcThreadAttribute DeleteProcThreadAttributeList'),
    'api-ms-win-core-processthreads-l1-1-0.dll': 'TerminateProcess',
}


TOKEN_ROUTES = {
    'api-ms-win-security-base-l1-1-0.dll': ('GetTokenInformation CreateWellKnownSid InitializeAcl '
                                           'AddAccessAllowedAce InitializeSecurityDescriptor '
                                           'SetSecurityDescriptorDacl SetSecurityDescriptorOwner '
                                           'SetSecurityDescriptorGroup'),
    'api-ms-win-core-processthreads-l1-1-0.dll': 'OpenProcessToken GetProcessTimes',
}


POLICY_ROUTES = {
    'kernel32.dll': 'GetProcessMitigationPolicy SetProcessMitigationPolicy HeapSetInformation SetThreadInformation',
}


# Opt-in two-thread profile only. The negative launcher, leaf, pair and
# historical witnesses do not bank these imports in their primary graphs.
SCHEDULED_ROUTES = {
    'kernel32.dll': ('CreateThread ResumeThread ExitThread GetThreadContext '
                     'CreateThreadpoolWork SubmitThreadpoolWork CloseThreadpoolWork '
                     'CreateThreadpoolTimer SetThreadpoolTimer WaitForThreadpoolTimerCallbacks '
                     'CloseThreadpoolTimer CreateThreadpoolWait SetThreadpoolWait CloseThreadpoolWait '
                     'FreeLibraryWhenCallbackReturns RegisterWaitForSingleObject UnregisterWaitEx'),
    'api-ms-win-core-libraryloader-l1-2-0.dll': 'DisableThreadLibraryCalls',
    'api-ms-win-core-processthreads-l1-1-0.dll': 'CreateThread ResumeThread SuspendThread',
    'api-ms-win-core-processthreads-l1-1-1.dll': 'GetThreadContext',
    'api-ms-win-crt-runtime-l1-1-0.dll': '_beginthreadex _endthreadex',
}

def providers(closure,scheduled=False):
    names = {('api-ms-win-core-'+key+'.dll', name) for key, group in CONTRACTS.items()
             for name in group.split()}
    kernel = {name for _,name in names} | set(DIRECT.split())
    require(len(kernel) == 47 and len(names) == 39, 'profile service list changed')
    names.update(('kernel32.dll', n) for n in kernel)
    if closure:
        names.update((dll, n) for routes in (EXTRA, PROFILE_ROUTES, PERSONALITY_ROUTES, REGISTRY_ROUTES, SEARCH_ROUTES, BOOT_ROUTES, SYNC_ROUTES, LOCAL_ROUTES, CV_ROUTES, JOB_ROUTES, TOKEN_ROUTES, POLICY_ROUTES) for dll, group in routes.items() for n in group.split())
    if scheduled:
        require(closure,'scheduled runtime requires the authenticated five-image profile')
        names.update((dll,n) for dll,group in SCHEDULED_ROUTES.items() for n in group.split())
    return names


class ReadOnlyPE:
    def __init__(self, path):
        self.data = path.read_bytes()
        self.identity = prepare.describe(path.name, self.data)
        self.opt = self.n('I',60)[0]+24
        section = self.opt+self.n('H',self.opt-4)[0]
        self.sections = []
        for i in range(self.n('H',self.opt-18)[0]):
            header = section+40*i
            virtual, first, raw, disk = self.n('IIII',header+8)
            flags, = self.n('I',header+36)
            self.sections.append((first, virtual, raw, disk, flags))

    def n(self, fmt, offset):
        return struct.unpack_from('<'+fmt, self.data, offset)

    def at(self, rva, size=1):
        for start, _, raw, disk, _ in self.sections:
            if start <= rva and rva+size <= start+raw:
                offset = disk+rva-start
                require(offset+size <= len(self.data),'raw data out of range')
                return offset
        raise ValueError('not file-backed')

    def name(self, rva):
        start = self.at(rva)
        end = self.data.index(b'\x00',start,start+2048)
        self.at(rva,end-start+1)
        return self.data[start:end].decode('ascii')

    def descriptor(self, i):
        return self.n('II', self.opt+112+8*i)

    def ordinary(self):
        rva,size = self.descriptor(1)
        for i in range(size//20):
            row = self.n('5I',self.at(rva+20*i,20))
            if not any(row):
                return
            dll = self.name(row[3]).lower()
            table = row[0] or row[4]
            for j in range(4096):
                cell, = self.n('Q',self.at(table+8*j,8))
                if not cell:
                    break
                require(cell < 1<<32, 'unexpected ordinary ordinal')
                yield dll, self.name(cell+2)
            else:
                raise ValueError('missing lookup terminator')
        raise ValueError('missing import terminator')

    def exports(self):
        rva, size = self.descriptor(0)
        base,total,names,eat,pointers,indices = self.n('6I',self.at(rva,40)+16)
        result = {}
        for i in range(names):
            name = self.name(self.n('I',self.at(pointers+4*i,4))[0])
            index, = self.n('H',self.at(indices+2*i,2))
            require(index < total and name not in result, 'ambiguous export')
            target, = self.n('I', self.at(eat+4*index,4))
            require(target and not rva <= target < rva+size, 'missing or forwarded export')
            matches=[(flags, target-start>=raw) for start,virtual,raw,_,flags in self.sections
                     if start<=target<start+max(virtual,raw)]
            require(len(matches)==1, 'export missing section')
            flags,bss = matches[0]
            is_code = bool(flags & 0x20000000)
            require(not (is_code and flags & 0x80000000), 'writable executable')
            result[name] = ('code' if is_code else 'data', base+index)
        return result


def accounting(inputs, closure=False, scheduled=False):
    targets = prepare.LAUNCHER_CLOSURE if closure else prepare.TARGETS
    images = {name:ReadOnlyPE(inputs/name) for name in targets}
    exports = {name:pe.exports() for name,pe in images.items()}
    enabled = providers(closure,scheduled)
    result = {}
    for name,pe in images.items():
        counts, missing = Counter(), []
        for dll, symbol in pe.ordinary():
            if dll in images:
                require(symbol in exports[dll], 'missing original export: '+dll+'!'+symbol)
                kind,_ = exports[dll][symbol]
                counts[kind] += 1
            elif (dll, symbol) in enabled:
                counts['providers'] += 1
            else:
                missing.append(dll+'!'+symbol)
        if not missing:
            closed = {'vcruntime140.dll':(0,0,35), 'vcruntime140_1.dll':(5,0,22)}
            if scheduled:
                closed.update({'msvcp140.dll':(18,0,167),'mozglue.dll':(45,4,186)})
            require(closure and closed.get(name)==(counts['code'],counts['data'],counts['providers']),
                    'provider set changed; review next gate')
        result[name] = (counts['code'],counts['data'],counts['providers'],len(missing),
                        missing[0] if missing else 'none')
    return result


def runtime_facts(pe):
    """Rebuild the leaf's staged digest and check its three original branches."""
    require(pe.identity['sha256']==prepare.LAUNCHER_CLOSURE['vcruntime140.dll'][1],
            'wrong runtime leaf')
    staged=bytearray(0x2c000)
    staged[:1024]=pe.data[:1024]
    for rva,_,n,disk,_ in pe.sections:
        staged[rva:rva+n]=pe.data[disk:disk+n]
    old=pe.identity['image_base']
    delta=BASES['vcruntime140.dll']-old
    reloc,n=pe.descriptor(5)
    end=reloc+n
    seen=set()
    while reloc<end:
        page,size=pe.n('II',pe.at(reloc,8))
        require(size>=8 and size%4==0 and reloc+size<=end,'invalid runtime block')
        for i in range(8,size,2):
            slot,=pe.n('H',pe.at(reloc+i,2))
            rva=page+(slot&4095)
            require(slot>>12==10 and rva not in seen and not rva%8,'invalid runtime DIR64')
            seen.add(rva)
            original,=pe.n('Q',pe.at(rva,8))
            require(old<=original<old+len(staged),'external runtime address')
            struct.pack_into('<Q',staged,rva,original+delta)
        reloc+=size
    digest=hashlib.sha256(staged).hexdigest()
    require(len(seen)==196 and digest=='4eb525ab3b32ef20ccc775656cb976c32c91a3551e17d936895ab55ac33f4fa3',
            'staged runtime differs')
    d=pe.at(end,632)
    at=d+24
    defaults=[]
    while at<d+152:
        original,off,alternates,fixsize=pe.n('4I',at)
        tree=d+152+off
        version,n=pe.n('II',tree)
        require(version==1 and n and not n%8 and tree+8+n<=d+632,'runtime override tree')
        node=0
        while True:
            left,right,predicate=pe.n('HHI',tree+8+node*8)
            if (left,right,predicate)==(0,0,0):
                require(node+1==n//8,'unexpected terminal')
                break
            require(node<left<n//8 and node<right<n//8 and left!=right and
                    predicate in (315,319),'unsupported runtime override')
            node=left
        fix=at+16+alternates
        page,block,slot=pe.n('III',fix)
        front=page+(slot&4095)-1
        opcode,displacement=pe.n('Bi',pe.at(front,5))
        require(opcode==0xe9 and front+5+displacement==original and block==fixsize==12
                and slot>>12==1,'wrong default target')
        defaults.append(original)
        at=fix+fixsize
    require(defaults==[0x1da00,0x1db00,0x1e580],'missing original function')
    cfg=pe.at(pe.descriptor(10)[0],320)
    flags,=pe.n('I',cfg+144)
    va,eh_count=pe.n('QQ',cfg+264)
    require(flags&0x00400000 and eh_count==15 and va==old+0x20178,
            'missing guarded continuation table')
    return dict(dir64=len(seen),defaults=defaults,eh=eh_count,staged_sha256=digest)


def policy(pe):
    """Count classes directly from signed guard tables and override rows."""
    table, size = pe.descriptor(10)
    r = pe.at(table, size)
    va, n, flags = pe.n('QQI',r+128)
    stride = 4+(flags>>28)
    require(0 < n <= 2048 and stride in (4,5), 'unrecognized guard table layout')
    start = pe.at(va-pe.identity['image_base'],n*stride)
    dynamic = set()
    if pe.identity['sha256'] == prepare.LAUNCHER_CLOSURE['vcruntime140.dll'][1]:
        rel, length = pe.descriptor(5)
        header = pe.at(rel+length,632)
        version, table_size, kind, block_size, record_bytes = pe.n('IIQII',header)
        require((version,table_size,kind,block_size,record_bytes) == (1,624,7,612,128),
                'unrecognized dynamic table')
        p,end = header+24,header+24+record_bytes
        while p < end:
            orig, _, alts, fixups = pe.n('4I',p)
            require(alts%4 == 0 and fixups == 12 and p+16+alts+fixups <= end,
                    'bad override bounds')
            dynamic.add(orig)
            p += 16
            dynamic.update(pe.n(str(alts//4)+'I',p))
            p += alts
            page, size, offset = pe.n('IIH',p)
            require(size == 12 and offset >> 12 == 1, 'unsupported override encoding')
            dynamic.add(page+(offset&4095)-1)
            p += fixups
        require(p == end, 'trailing override record')
    result = dict(allowed=0, fid_denied=0, export_denied=0, pending=0)
    for i in range(n):
        pos = start+i*stride
        target, = pe.n('I',pos)
        metadata = 0 if stride==4 else pe.data[pos+4]
        require(metadata in (0,1,2), 'unrecognized target mask')
        key = 'pending' if not metadata and target in dynamic else (
            'allowed','fid_denied','export_denied')[metadata]
        result[key] += 1
    return result


def startup_facts(pe):
    """Derive the dependency edges, static TLS template and entry points from original bytes.

    This is distinct from the guest's observations of its own private page tables.
    No untrusted image can reach this parser: ReadOnlyPE verifies its exact digest.
    """
    targets = tuple(prepare.LAUNCHER_CLOSURE)
    edges = sorted({targets.index(dll) for dll, _ in pe.ordinary() if dll in targets})

    def section(rva, size, access):
        require(rva >= 0 and size > 0, 'bad startup range')
        flags = [mask & 0xE0000000 for addr, count, _, _, mask in pe.sections
                 if addr <= rva and rva+size <= addr+count]
        require(flags == [access], 'unexpected PE section access for startup range')

    iat, size = pe.descriptor(12)
    section(iat, size, 0x40000000)
    pe.at(iat, size)
    require(not (iat % 8 or size % 8), 'unaligned IAT')
    section(pe.identity['entry_rva'], 1, 0x60000000)
    rva, size = pe.descriptor(9)
    result = dict(edges=edges, iat_readonly=True, tls=None, callbacks=[])
    if not rva:
        require(size == 0, 'bad empty TLS record')
        return result
    require(size == 40, 'unexpected TLS record size')
    start, end, index, callbacks, zero, align = pe.n('QQQQII', pe.at(rva, size))
    base = pe.identity['image_base']
    require(base <= start < end and zero == 0 and align == 0x400000, 'unexpected TLS template')
    section(start-base, end-start, 0xc0000000)
    pe.at(start-base, end-start)
    section(index-base, 4, 0xc0000000)
    result['tls'] = dict(template=start-base, bytes=end-start, index=index-base)
    for i in range(16):
        slot = callbacks-base+i*8
        section(slot, 8, 0x40000000)
        addr, = pe.n('Q', pe.at(slot, 8))
        if not addr:
            return result
        section(addr-base, 1, 0x60000000)
        pe.at(addr-base)
        result['callbacks'].append(addr-base)
    raise ValueError('missing TLS callback terminator')


def startup_line(images):
    """Require a unique initialization order, computed from the DLL graph."""
    tasks = [images[name]['startup'] for name in prepare.LAUNCHER_CLOSURE]
    edges = sum(len(t['edges']) for t in tasks)
    pending = set(range(len(tasks)))
    order = []
    while pending:
        ready = [i for i in pending if not pending.intersection(tasks[i]['edges'])]
        require(len(ready) == 1, 'cyclic or ambiguous signed dependency graph')
        order.append(ready[0])
        pending.remove(ready[0])
    require(order[-1] == 0, 'EXE is not last')
    tls = sum(t['tls'] is not None for t in tasks)
    calls = sum(len(t['callbacks']) for t in tasks)
    ro = sum(t['iat_readonly'] for t in tasks)
    dlls = ','.join(str(i) for i in order[:-1])
    return (f'KWIN-FF: startup order={dlls} edges={edges} tls={tls} callbacks={calls} '
            f'steps={len(order)+calls} iat-ro={ro} active=0')
