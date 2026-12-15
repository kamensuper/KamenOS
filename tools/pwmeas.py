#!/usr/bin/env python3
"""Measure how busy an idle KamenOS guest keeps QEMU: interrupts per second by line, and QEMU's host CPU time.

usage: pwmeas.py <monitor-socket> [seconds]

Both interrupt samples are timestamped at the moment the monitor command is sent, and the rate is taken over
the time between those two moments. QEMU's CPU time is read from /proc at the same two moments.
This says how often the guest is woken under emulation. It is not a power measurement.
"""
import os, re, socket, sys, time


def qemu_pid(sock):
    """The QEMU process whose command line names this monitor socket: several guests may be running."""
    found = []
    for p in os.listdir('/proc'):
        if not p.isdigit():
            continue
        try:
            with open(f'/proc/{p}/comm') as f:
                if not f.read().strip().startswith('qemu-system'):
                    continue
            with open(f'/proc/{p}/cmdline', 'rb') as f:
                args = f.read().decode(errors='replace').split('\0')
        except OSError:
            continue
        if any(a == f'unix:{sock}' or a.startswith(f'unix:{sock},') for a in args):
            found.append(int(p))
    if len(found) != 1:
        sys.exit(f'pwmeas: {len(found)} qemu-system processes use the monitor socket {sock}; expected exactly one')
    return found[0]


def cpu_ticks(pid):
    with open(f'/proc/{pid}/stat') as f:
        fields = f.read().rsplit(')', 1)[1].split()
    return int(fields[11]) + int(fields[12])          # utime + stime


class Monitor:
    def __init__(self, path):
        self.s = socket.socket(socket.AF_UNIX)
        self.s.connect(path)
        self.drain(0.5)

    def drain(self, quiet):
        self.s.settimeout(quiet)
        buf = b''
        try:
            while True:
                chunk = self.s.recv(65536)
                if not chunk:
                    break
                buf += chunk
        except socket.timeout:
            pass
        return buf.decode(errors='replace').replace('\r', '')

    def cmd(self, text):
        """Send one monitor command; return (time it was sent, its output)."""
        sent = time.monotonic()
        self.s.sendall((text + '\n').encode())
        return sent, self.drain(0.5)


def irq_counts(text):
    """Counts from the first statistics block only (the i8259 and ioapic blocks repeat each other)."""
    counts, blocks = {}, 0
    for line in text.split('\n'):
        if line.startswith('IRQ statistics'):
            blocks += 1
            continue
        m = re.match(r'\s*(\d+):\s*(\d+)\s*$', line)
        if m and blocks == 1:
            counts[int(m.group(1))] = int(m.group(2))
    return counts


def main():
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    seconds = float(sys.argv[2]) if len(sys.argv) > 2 else 20.0
    pid, mon, hz = qemu_pid(sys.argv[1]), Monitor(sys.argv[1]), os.sysconf('SC_CLK_TCK')

    c0 = cpu_ticks(pid)
    t0, out0 = mon.cmd('info irq')
    time.sleep(seconds)
    c1 = cpu_ticks(pid)
    t1, out1 = mon.cmd('info irq')

    a, b, dt = irq_counts(out0), irq_counts(out1), t1 - t0
    if not b:
        sys.exit('pwmeas: the monitor returned no interrupt statistics')
    total = 0.0
    print(f'interval {dt:.2f} s, qemu pid {pid}')
    for line in sorted(b):
        rate = (b[line] - a.get(line, 0)) / dt
        total += rate
        print(f'  irq {line:2d}: {rate:8.1f} per second')
    print(f'  all   : {total:8.1f} per second')
    print(f'qemu host CPU: {(c1 - c0) / hz / dt * 100:.1f}% of one core')


if __name__ == '__main__':
    main()
