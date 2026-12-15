#!/usr/bin/env python3
"""Check Win64 Firefox evidence, independently of the KamenOS launcher logger.

The current genuine gate is *pre-entry rejection*. Only --expect-stop makes
that result return 0. No number of passing probes or name lookups can stand
in for observed browser execution. No external API or network is required.
"""
import argparse
from pathlib import Path
import hashlib
import json
import os
import re
import subprocess
import sys
import identity
import live_trace
import prepare
from prepare import require
import boot_guest
import check_serial as serial

HERE = Path(__file__).resolve().parent
FILTER = '0x401000..0x401003,0x14003aeb0..0x14003aef0,0x180053640..0x180053680'
BLOCKED_FILTER = '0x401000..0x401003,0x140000000..0x140109fff,0x180000000..0x1800b8fff,0x181000000..0x18109cfff,0x182000000..0x18202bfff,0x183000000..0x18300bfff,0x60006000..0x60006fff'
CLOSURE_FILTER = BLOCKED_FILTER + live_trace.FILTER_EXTRA
STOP = 'KWIN-FF: STOP stage=protection reason=cfg-cookie entered=0 published=0 reclaimed=1'
SEEDED_STOP = 'KWIN-FF: STOP stage=protection reason=cfg-dispatch entered=0 published=0 reclaimed=1'
SHUTDOWN = 'power: shutdown requested from a terminal'
COMMAND = 'cmdline: "kwin-probe kwin-protect kwin-firefox"'
def cpu_name(closure, seeded):
    require(not seeded or closure, 'the two-image gate does not include per-load cookie seeding')
    return 'max,la57=off,+nx' + ((',+rdrand' if seeded else ',-rdrand') if closure else '')


def expected_lines(images, seeded=False):
    closure = len(images) == 5
    require(set(images) == set(prepare.LAUNCHER_CLOSURE if closure else prepare.TARGETS),
            'wrong set of verified images')
    order = prepare.LAUNCHER_CLOSURE if closure else prepare.TARGETS
    events = [identity.source_line(n, images[n]) for n in order]
    events += [identity.pe_line(n, images[n]) for n in order]
    for name in order:
        info = images[name]['normal_links']
        fields = ' '.join(f'{k}={info[k]}' for k in ('code','data','providers','missing','first'))
        events.append(f'KWIN-FF: link {name} ' + fields)
    if closure:
        leaf=images['vcruntime140.dll']
        facts=leaf['runtime']
        typed=leaf['normal_links']['providers']
        require(leaf['normal']==35 and 0<=typed<=35,'invalid leaf service count')
        events.append(f"KWIN-FF: runtime leaf=3 dir64={facts['dir64']} defaults={len(facts['defaults'])} "
                      f"eh={facts['eh']} typed={typed}/35 private-iat={35 if typed==35 else 0} active=0")
        n, fid, export, pending = (sum(im['policy'][key] for im in images.values()) for key in
                                   ('allowed','fid_denied','export_denied','pending'))
        require((n,fid,export,pending) == (1311,6,865,4), 'unexpected combined guard count')
        events.append(f'KWIN-FF: policy candidates={n} fid-denied={fid} export-denied={export} override-pending={pending}')
        if seeded:
            # One near-target control per row per action, plus wrong owner/root,
            # 16 bad frame fields, 8 absent targets, two non-code sites/image
            # and four wrong returns. No guest instruction is executed.
            denied = 2*(fid+export+pending)
            rows = n + fid + export + pending
            negative = 2*(rows + 2 + 16 + 8 + 2*len(images) + 4)
            events.append(f'KWIN-FF: dryframe images={len(images)} slots={2*len(images)} '
                          f'check={n} dispatch={n} deny={denied} negative={negative} live=0')
            events.append(identity.launch_graph.startup_line(images))
            events.append('KWIN-FF: cfg-control cpl=3 check=1 dispatch=1 provider=1 deny=4 pe=0')
        flag = int(seeded)
        events.append(f'KWIN-FF: guard targets={n} entropy={flag} seeded={flag} enforcement=0')
    require(closure or not seeded, 'no guard copying with two-image mode')
    return events+[SEEDED_STOP if seeded else STOP]


def check_log(raw, firmware, images, seeded=False):
    require(firmware in ('bios','uefi'), 'unknown firmware')
    base = serial.inspect(raw, require_desktop=True, protect=True)
    require(base['ok'], 'failed CPL3 or memory protection controls')
    lines = [serial.TIMESTAMP.sub('', serial.OVMF.sub('', line.rstrip('\r')))
             for line in raw.decode('utf-8','replace').split('\n')]
    expected_fw = 'UEFI' if firmware == 'uefi' else 'legacy BIOS'
    require(any(s.startswith('KamenOS ') and ' starting, firmware: '+expected_fw in s for s in lines),
            'wrong firmware')
    events = expected_lines(images, seeded)
    observed = [s for s in lines if s.startswith('cmdline:') or 'KWIN' in s]
    require(observed == [COMMAND, *serial.SUITE, *serial.PROTECTIONS, *events],
            'missing, reordered, extra, or incorrect diagnostic/Firefox line')
    mount = [i for i,s in enumerate(lines) if s.startswith('falsfs: mounted') and 'from ram0' in s]
    desktop = [i for i,s in enumerate(lines) if serial.DESKTOP.fullmatch(s)]
    require(len(mount) == len(desktop) == lines.count(SHUTDOWN) == 1 and
            lines.index(events[-1]) < mount[0] < desktop[0] < lines.index(SHUTDOWN),
            'wrong launch/recovery/poweroff order')
    return events


def observed_trace(raw, closure=False, seeded=False):
    """Distinguish CPU state from merely translating instructions or emitting text.

    The smoke probes have known instruction bytes and CPL3 RIP. They calibrate
    the trace only. This gate intentionally rejects *any* apparently executed
    browser block: there must be none when metadata is rejected before entry.
    A later runtime gate must verify bytes and the post-instruction state,
    not just observe an address or receive a launcher-generated message.
    """
    require(0 < len(raw) < 1048576, 'missing or unbounded TCG trace')
    text = raw.decode('ascii')
    records = [(int(rip,16), int(cpl)) for rip,cpl in
               re.findall(r'^RIP=([0-9a-f]{16}) .*? CPL=(\d)\b', text, re.M)]
    smoke = [rip for rip,cpl in records if rip == 0x401000 and cpl == 3]
    require(len(smoke) >= 6 and len(records) == text.count('RIP='), 'missing calibration CPU samples')
    require(not seeded or closure, 'control gate requires signed closure')
    # Enforce the full user-mode call trace separately. Even numerically
    # allowed Firefox targets must never execute in this calibration VM.
    proof = live_trace.control_trace(raw, seeded) if closure else None
    require(all(cpl == 3 and (rip == 0x401000 or
                (seeded and (0x60007000 <= rip < 0x60009000 or 0x60001800 <= rip <= 0x60001807)))
                for rip,cpl in records),
            'observed an unexpected execution address during a declared pre-entry stop')
    # Timer interrupts can produce duplicate leading entry blocks. Demand
    # every distinct calibrator in order, not one repeated CPL3 observation.
    at = 0
    for prefix in ('b8 01 00 00 00', '0f 0b', '48 83 ec 38', 'b8 01 00 00 00',
                   '66 c7 04 24 0f 0b', 'c6 05 f9 ff ff ff c6'):
        matched = re.search(r'^0x0*401000:\s+'+prefix, text[at:], re.M)
        require(matched, 'missing or misordered calibrated instruction')
        at += matched.end()
    space = re.findall(r'^CR0=[0-9a-f]{8} CR2=[0-9a-f]{16} CR3=([0-9a-f]{16}) CR4=', text, re.M)
    require(len(space) == len(records) and len(set(space)) >= 2 and
            len(re.findall(r'^CS =0023 .* DPL=3 CS64 ', text, re.M)) == len(records),
            'missing CPL3 long-mode code or address-space evidence')
    ranges = BLOCKED_FILTER if closure else FILTER
    intervals = [tuple(int(h,16) for h in rule.split('..')) for rule in ranges.split(',')][1:]
    locations = [int(h,16) for h in re.findall(r'^0x([A-Fa-f0-9]+):',text,re.M)]
    require(not any(lo<=address<=hi for address in locations for lo,hi in intervals),
            'unexpected browser or guard translation')
    return dict(kind='QEMU TCG in_asm,cpu,nochain', address_filter=CLOSURE_FILTER if closure else FILTER,
                trace_sha256=hashlib.sha256(raw).hexdigest(), calibration_cpl3_samples=len(smoke),
                firefox_entry_samples=0, mozglue_entry_samples=0, cfg_control=proof,
                scope=('Five complete staged PE ranges excluded. Separate KamenOS controls only.' if closure else
                       'Preferred entry windows only; this does not exclude execution at any other address.'))


def replay(iso, directory, source, firmware, seeded=False):
    report = json.loads((directory/'boot.json').read_text())
    require(report['iso_sha256'] == prepare.digest(iso) and report['firmware'] == firmware and
            report['cpu'] == cpu_name(len(source['images']) == 5, seeded) and report['ram_mib'] == 512 and
            report['mode'] == 'diagnostic' and report['protections'] is True and
            report['passed'] is True and report['qemu_exit'] == 0 and
            report['guest_disks'] == 0 and report['network'] is False and
            report['keyboard_verified'] is True and report['checked_protocol'] is True,
            'not an isolated genuine boot of the requested image')
    for name, leaf in (('serial','serial.log'),('desktop','desktop.png'),('terminal','terminal.png')):
        require(prepare.digest(directory/leaf) == report[name+'_sha256'], 'changed '+leaf)
    require(report['desktop_sha256'] != report['terminal_sha256'], 'missing interactive terminal')
    raw = (directory/'serial.log').read_bytes()
    events = check_log(raw, firmware, source['images'], seeded)
    trace = observed_trace((directory/'entry.log').read_bytes(), len(source['images']) == 5, seeded)
    return dict(schema=1, iso_sha256=report['iso_sha256'], firmware=firmware,
                inputs=source, events=events, trace=trace, serial_sha256=report['serial_sha256'],
                clean_terminal_shutdown=True, gate='pre-entry rejection', stop='protection/cfg-dispatch' if seeded else 'protection/cfg-cookie',
                stages=dict(original_inputs='verified', admission='blocked', firefox_instruction='not observed',
                            launcher='not observed', browser_parent='not observed',
                            gecko_local_page='not observed', interaction_and_repaint='not observed'),
                firefox_running=False)


def run(opts):
    prepare.verify_signed(opts.release)
    source = identity.inside(opts.iso, opts.inputs, opts.launcher_closure)
    directory = opts.out.resolve()
    manifest = directory/'firefox.json'
    if not opts.replay:
        require(not directory.exists(), 'choose a fresh private output directory')
        directory.mkdir(mode=0o700,parents=True)
        wrapper = HERE/('trace-closure.sh' if opts.launcher_closure else 'trace-qemu.sh')
        ranges = CLOSURE_FILTER if opts.launcher_closure else FILTER
        require(ranges in wrapper.read_text() and os.access(wrapper,os.X_OK),
                'missing trace-qemu.sh, set executable permission if unzipped')
        args = argparse.Namespace(iso=opts.iso, out=directory, qemu=str(wrapper),
            ovmf_code=opts.ovmf_code if opts.uefi else None,
            ovmf_vars=opts.ovmf_vars if opts.uefi else None, ram=512,
            cpu=cpu_name(opts.launcher_closure, opts.rdrand),
            diagnostic=True, protect=True, no_input=False, timeout=120,
            checker=Path(serial.__file__))
        record = dict(passed=False, schema=1)
        try:
            boot_guest.perform(args, record)
        finally:
            (directory/'boot.json').write_text(json.dumps(record, indent=2, sort_keys=True)+'\n')
    proof = replay(opts.iso, directory, source, 'uefi' if opts.uefi else 'bios', opts.rdrand)
    if opts.replay:
        require(proof == json.loads(manifest.read_text()), 'replay disagrees with recorded proof')
    else:
        manifest.write_text(json.dumps(proof, indent=2, sort_keys=True)+'\n')
    print(f'{proof["firmware"]}: verified pre-entry stop. Firefox is NOT running.')
    return 0 if opts.expect_stop else 3


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('iso',type=Path)
    parser.add_argument('out',type=Path)
    parser.add_argument('--release',type=Path,required=True)
    parser.add_argument('--inputs',type=Path,required=True)
    parser.add_argument('--launcher-closure',action='store_true')
    parser.add_argument('--rdrand',action='store_true',help='require guard cookie seeding in closure mode')
    parser.add_argument('--uefi',action='store_true')
    parser.add_argument('--ovmf-code',type=Path,default=os.getenv('OVMF_CODE','/usr/share/OVMF/OVMF_CODE_4M.fd'))
    parser.add_argument('--ovmf-vars',type=Path,default=os.getenv('OVMF_VARS','/usr/share/OVMF/OVMF_VARS_4M.fd'))
    parser.add_argument('--replay',action='store_true',help='validate a previous run, no new QEMU')
    parser.add_argument('--expect-stop',action='store_true',help='return 0 only for the expected rejection')
    return run(parser.parse_args())


if __name__ == '__main__':
    try:
        sys.exit(main())
    except (OSError, KeyError, TypeError, ValueError, RuntimeError, subprocess.SubprocessError) as err:
        print('Firefox proof rejected:',err, file=sys.stderr)
        sys.exit(2)

