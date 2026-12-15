# Signed paired runtime: optional secondary thread

Requires the private paired runtime build and the thread-observation broker.
This is isolated from ordinary builds, the pre-entry Firefox profile and the
primary-only runtime-pair witness. Invoke from a checkout prepared for the
paired profile. Keep the official input files local.

    make -j3 kwin-firefox-worker-iso
    iso=build/kamenos-win64-worker.iso
    trace="$(realpath compat/firefox/tests/trace_worker.sh)"
    chmod +x "$trace"
    for rng in +rdrand -rdrand; do
      python3 -B compat/tests/boot_guest.py "$iso" "worker-bios-$rng" \
        --ram 512 --cpu "max,la57=off,+nx,$rng" --checker --protect --qemu "$trace"
      python3 -B compat/tests/boot_guest.py "$iso" "worker-uefi-$rng" \
        --ram 512 --cpu "max,la57=off,+nx,$rng" --checker --protect --qemu "$trace" \
        --ovmf-code "$OVMF_CODE" --ovmf-vars "$OVMF_VARS"
    done
    python3 -B compat/firefox/tests/check_worker.py "$iso" worker-{bios,uefi}-{+,-}rdrand

Use new directories for each run. As in the pair verifier, no external
network, physical disk or host directory is supplied to the guest. The
QEMU trace is local evidence and contains third-party machine code. Do
not include that trace or the ISO in a redistributable source archive.

The same sealed paired VM, not the browser, calls the two signed DLL
entries for process attach. Then the fixed supervisor-approved Win64
driver creates exactly one secondary thread. Real register/FX switching,
a private stack, a distinct TEB and a typed waitable thread handle are
used. The worker calls the same signed entries for thread attach and
reverse thread detach, verifies its TID and TEB and returns an exit code.
The primary waits, retrieves the code, closes the handle and performs the
original reverse process detach. Guards recheck the active scheduler lane,
VM, hardware TEB, registers and immutable callsites. The two particular
DLLs have no static TLS directories; the profile rejects such directories
rather than skipping their handling. An unresolved destructor or another
unhandled callback rejects completion. No arbitrary thread start routine,
foreign process or unsupervised thread is admitted by this profile.

The verifier reads independent QEMU CPU records for eight actual DLL
entry transitions, checking order, CPL, CR3, GS base, stack and arguments,
alongside serial and boot assertions. Timer preemption can vary switch
counts. With no entropy, the same ISO must stop before any PE execution.
This proof does not bind CreateThread globally, launch firefox.exe, or
claim that a web page opened.
