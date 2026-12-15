#!/bin/bash
# Offline. No network, installation, persistent VM disk, elevated access or host PE execution.
set -euo pipefail
umask 077
if [ "$#" != 3 ]; then
 printf 'Usage: bash reproduce.sh KAMENOS_BASE MOZILLA_RELEASE NEW_WORK_DIR\n' >&2
 exit 2
fi
here=$(cd "$(dirname "$0")" && pwd)
base=$(cd "$1" && pwd)
release=$(cd "$2" && pwd)
mkdir -m 700 -- "$3"
work=$(cd "$3" && pwd)
python3 -B "$here/stage.py" --base "$base" --out "$work/kamenos"
cd "$work/kamenos"
make -s -C limine
d=compat/firefox-acceptance
inputs="$work/inputs"
out="$work/evidence"
python3 -B "$d/prepare.py" --release "$release" --output "$inputs" --launcher-closure > "$work/preparation.json"
run_one(){
 local mode=$1 fw=$2 rng=$3 iso=$4 dir="$out/$1/$1-$2-$3"
 local args=( "$iso" "$dir" --release "$release" --inputs "$inputs" )
 if [[ $fw == uefi ]]; then args+=(--uefi); fi
 if [[ $rng == on ]]; then args+=(--rdrand); fi
 if [[ $mode == closure ]]; then
    args+=(--launcher-closure)
    python3 -B "$d/boot_firefox.py" "${args[@]}" --expect-stop
    python3 -B "$d/test_controls.py" "${args[@]}" > "$dir/controls.json"
 else
    python3 -B "$d/boot_application.py" "${args[@]}"
 fi
}
for mode in exe closure; do
 case "$mode" in
   closure) iso=build/kamenos-win64-firefox.iso; target=kwin-firefox-iso ;;
   *) iso=build/kamenos-win64-$mode.iso; target=kwin-firefox-$mode-iso ;;
 esac
 mkdir -m 700 -p "$out/$mode"
 make -s -j"${JOBS:-3}" "$target" FF_RELEASE="$release" FF_INPUTS="$inputs"
 sha256sum "$iso" build/kamenos.elf | tee "$out/$mode/build.sha256"
 for rng in on off; do
    run_one "$mode" bios "$rng" "$iso" & a=$!
    run_one "$mode" uefi "$rng" "$iso" & b=$!
    failed=0
    wait "$a" || failed=1
    wait "$b" || failed=1
    if [ "$failed" != 0 ]; then exit 1; fi
 done
done
python3 -B "$d/check_matrix.py" "$iso" "$out/closure" --release "$release" --inputs "$inputs" >"$out/matrix.json"
for fw in bios uefi; do
 for rng in on off; do
    opts=()
    if [ "$fw" = uefi ]; then opts+=(--uefi); fi
    if [ "$rng" = on ]; then opts+=(--rdrand); fi
    python3 -B "$d/boot_application.py" build/kamenos-win64-exe.iso "$out/exe/exe-$fw-$rng" --inputs "$inputs" --release "$release" --replay "${opts[@]}"
 done
done
cat "$out/matrix.json"
echo 'Verified Firefox.exe application main. Controlled startup stop before browser UI.'
