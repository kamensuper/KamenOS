/* KamenOS kernel - CPU tables, interrupts, timers, clock */
#include "k.h"
#include "idle.h"
#include "kwin_enter.h"

/* ---- GDT / IDT ---- */
/* 0x18/0x20: user data/code, 0x28: 16-byte TSS. Initially absent. */
static u64 gdt[7] = { 0, 0x00AF9A000000FFFFULL, 0x00AF92000000FFFFULL };
struct PACKED dtr { u16 limit; u64 base; };
struct PACKED idtent { u16 lo; u16 sel; u8 ist; u8 attr; u16 mid; u32 hi; u32 zero; };
static struct idtent idt[256];
extern u64 isr_table[48];
extern void isr_ignore(void);
static void (*irq_fn[16])(void);

volatile u64 pit_ticks;
u64 tsc_hz, idle_tsc;
bool irq_alive, idle_tickless;
char cpu_brand[64], cpu_vendor[16];
int tz_offset_min;
static u64 tsc_boot, tsc_per_us = 2000, epoch_boot;

static void idt_set(int v, u64 fn) {
    idt[v] = (struct idtent){ (u16)fn, 0x08, 0, 0x8E, (u16)(fn >> 16), (u32)(fn >> 32), 0 };
}
static const char *exc_name[] = {
    "divide error", "debug", "NMI", "breakpoint", "overflow", "bound range", "invalid opcode", "device not available",
    "double fault", "coprocessor overrun", "invalid TSS", "segment not present", "stack fault", "general protection",
    "page fault", "reserved", "x87 fault", "alignment check", "machine check", "SIMD fault" };

void isr_handler(struct regs *r) {
    /* NMI, double fault and machine check are never a program exit.
       Keep the normal panic path for every kernel-mode fault. */
    if ((r->cs & 3) == 3 && (r->vec == 0x80 ||
        (r->vec < 32 && r->vec != 2 && r->vec != 8 && r->vec != 18))) {
        kwin_trap(r);
        return;
    }
    if (r->vec < 32) {
        u64 cr2; __asm__ volatile("mov %%cr2,%0" : "=r"(cr2));
        panic("CPU exception %lu (%s)  err=%lx  rip=%lx  cr2=%lx  rsp=%lx",
              r->vec, r->vec < 20 ? exc_name[r->vec] : "reserved", r->err, r->rip, cr2, r->rsp);
    }
    if (r->vec >= 48) panic("Unexpected CPU vector %lu at rip=%lx", r->vec, r->rip);
    int irq = (int)r->vec - 32;
    if (irq == 7 || irq == 15) {                               /* spurious IRQ check */
        u16 port = irq == 7 ? 0x20 : 0xA0;
        outb(port, 0x0B);
        if (!(inb(port) & 0x80)) { if (irq == 15) outb(0x20, 0x20); return; }
    }
    if (irq_fn[irq]) irq_fn[irq]();
    if (irq >= 8) outb(0xA0, 0x20);
    outb(0x20, 0x20);
    /* Always acknowledge the timer before a timeout can leave the ISR. */
    if (!irq && (r->cs & 3) == 3) kwin_trap(r);
}
void irq_install(int irq, void (*fn)(void)) {
    irq_fn[irq] = fn;
    if (irq < 8) outb(0x21, inb(0x21) & ~(1 << irq));
    else { outb(0xA1, inb(0xA1) & ~(1 << (irq - 8))); outb(0x21, inb(0x21) & ~(1 << 2)); }
}
static void pit_irq(void) { pit_ticks++; }

static void cpuid(u32 leaf, u32 *a, u32 *b, u32 *c, u32 *d) {
    __asm__ volatile("cpuid" : "=a"(*a), "=b"(*b), "=c"(*c), "=d"(*d) : "a"(leaf), "c"(0));
}

void cpu_init(void) {
    /* Interrupt handlers and shell coroutines never touch these registers. */
    u64 cr0, cr4; u32 mxcsr = 0x1f80;
    __asm__ volatile("mov %%cr0,%0; mov %%cr4,%1" : "=r"(cr0), "=r"(cr4));
    cr0 = (cr0 & ~12ull) | 2; cr4 |= 3ull << 9;
    __asm__ volatile("mov %0,%%cr0; mov %1,%%cr4; fninit; ldmxcsr %2" : : "r"(cr0), "r"(cr4), "m"(mxcsr) : "memory");
    struct dtr g = { sizeof gdt - 1, (u64)gdt };
    __asm__ volatile("lgdt %0\n pushq $0x08\n leaq 1f(%%rip), %%rax\n pushq %%rax\n lretq\n1:\n"
                     "mov $0x10, %%eax\n mov %%eax, %%ds\n mov %%eax, %%es\n mov %%eax, %%ss\n mov %%eax, %%fs\n mov %%eax, %%gs\n"
                     : : "m"(g) : "rax", "memory");
    for (int i = 0; i < 256; i++) idt_set(i, i < 48 ? isr_table[i] : (u64)isr_ignore);
    struct dtr d = { sizeof idt - 1, (u64)idt };
    __asm__ volatile("lidt %0" : : "m"(d));

    /* remap the legacy PIC to vectors 32..47 and mask everything */
    outb(0x20, 0x11); io_wait(); outb(0xA0, 0x11); io_wait();
    outb(0x21, 0x20); io_wait(); outb(0xA1, 0x28); io_wait();
    outb(0x21, 0x04); io_wait(); outb(0xA1, 0x02); io_wait();
    outb(0x21, 0x01); io_wait(); outb(0xA1, 0x01); io_wait();
    outb(0x21, 0xFF); outb(0xA1, 0xFF);

    u32 a, b, c, dd;
    cpuid(0, &a, &b, &c, &dd);
    memcpy(cpu_vendor, &b, 4); memcpy(cpu_vendor + 4, &dd, 4); memcpy(cpu_vendor + 8, &c, 4);
    cpuid(0x80000000, &a, &b, &c, &dd);
    if (a >= 0x80000004) {
        for (u32 i = 0; i < 3; i++) {
            u32 r[4]; cpuid(0x80000002 + i, &r[0], &r[1], &r[2], &r[3]);
            memcpy(cpu_brand + i * 16, r, 16);
        }
        char *s = cpu_brand; while (*s == ' ') s++;
        memmove(cpu_brand, s, strlen(s) + 1);
    } else strlcpy(cpu_brand, cpu_vendor, sizeof cpu_brand);
}

/* ---- real-time clock ---- */
static u8 cmos(u8 reg) { outb(0x70, reg | 0x80); io_wait(); return inb(0x71); }
static u64 days_from_civil(int y, int m, int d) {
    y -= m <= 2;
    i64 era = (y >= 0 ? y : y - 399) / 400;
    unsigned yoe = (unsigned)(y - era * 400);
    unsigned doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1;
    unsigned doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return (u64)(era * 146097 + (i64)doe - 719468);
}
void epoch_to_date(u64 t, struct datetime *o) {
    i64 z = (i64)(t / 86400) + 719468;
    u64 rem = t % 86400;
    i64 era = z / 146097;
    unsigned doe = (unsigned)(z - era * 146097);
    unsigned yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    int y = (int)yoe + (int)era * 400;
    unsigned doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    unsigned mp = (5 * doy + 2) / 153;
    o->day = (int)(doy - (153 * mp + 2) / 5 + 1);
    o->mon = (int)(mp < 10 ? mp + 3 : mp - 9);
    o->year = y + (o->mon <= 2);
    o->hour = (int)(rem / 3600); o->min = (int)(rem % 3600 / 60); o->sec = (int)(rem % 60);
    o->wday = (int)((t / 86400 + 4) % 7);
}
static void rtc_read(void) {
    for (int i = 0; i < 100000 && (cmos(0x0A) & 0x80); i++) cpu_pause();
    u8 s = cmos(0), mi = cmos(2), h = cmos(4), d = cmos(7), mo = cmos(8), y = cmos(9), rb = cmos(0x0B);
    int pm = h & 0x80; h &= 0x7F;
    if (!(rb & 4)) {
#define BCD(v) (v = (v & 0x0F) + (v >> 4) * 10)
        BCD(s); BCD(mi); BCD(h); BCD(d); BCD(mo); BCD(y);
    }
    if (!(rb & 2)) { if (h == 12) h = 0; if (pm) h += 12; }
    if (mo < 1 || mo > 12 || d < 1 || d > 31) { mo = 1; d = 1; }
    epoch_boot = days_from_civil(2000 + y, mo, d) * 86400 + h * 3600 + mi * 60 + s;
}
u64 clock_epoch_at(u64 ms) { return epoch_boot + ms / 1000 + (i64)tz_offset_min * 60; }
u64 clock_epoch(void) { return clock_epoch_at(time_ms()); }

/* ---- timers: the TSC is the clock, calibrated against PIT channel 2 so it works without IRQs ---- */
static void pit_periodic(void) { outb(0x43, 0x36); outb(0x40, 4773 & 0xFF); outb(0x40, 4773 >> 8); }   /* 250 Hz tick */
static void pit_oneshot(u32 count) { outb(0x40, count & 0xFF); outb(0x40, (count >> 8) & 0xFF); }      /* needs the mode cpu_idle_init selects */

/* 64-bit hardware TSS; a private kernel stack is mandatory on entry
   from CPL3. The I/O permission bitmap starts beyond the segment limit. */
struct PACKED kwin_tss {
    u32 reserved0;
    u64 rsp[3], reserved1, ist[7], reserved2;
    u16 reserved3, iomap;
};
_Static_assert(sizeof(struct kwin_tss) == 104, "AMD64 TSS layout");
static struct kwin_tss user_tss __attribute__((aligned(16)));
extern void kwin_isr80(void);

void kwin_cpu_arm(u64 rsp0) {
    bool first = !user_tss.rsp[0];
    user_tss.rsp[0] = rsp0;
    if (first) {
        u64 base = (u64)&user_tss;
        user_tss.iomap = sizeof user_tss;
        gdt[3] = 0x00CFF2000000FFFFULL;
        gdt[4] = 0x00AFFA000000FFFFULL;
        gdt[5] = (sizeof user_tss - 1) | ((base & 0xffffff) << 16) |
                 (0x89ULL << 40) | (((base >> 24) & 0xff) << 56);
        gdt[6] = base >> 32;
        /* LTR marks the descriptor busy. Reuse it on subsequent calls. */
        __asm__ volatile("ltr %0" : : "r"((u16)0x28) : "memory");
    }
    idt_set(0x80, (u64)kwin_isr80);
    idt[0x80].attr = 0xEE;             /* present DPL3 interrupt gate */
    if (idle_tickless) pit_periodic(); /* bound even a non-yielding guest */
}

void kwin_cpu_disarm(void) {
    idt_set(0x80, (u64)isr_ignore);    /* supervisor-only again */
    if (idle_tickless) outb(0x43, 0x30); /* normal idle will arm the next wake */
}

static u64 calibrate_once(void) {
    outb(0x61, (inb(0x61) & ~0x02) | 0x01);
    outb(0x43, 0xB0);
    outb(0x42, 0x9B); outb(0x42, 0x2E);                         /* 11931 ticks = 10 ms */
    u64 t0 = rdtsc(), t1 = t0;
    for (u32 i = 0; i < 40000000; i++) {
        if (inb(0x61) & 0x20) { t1 = rdtsc(); return (t1 - t0) * 100; }
    }
    return 0;
}
void time_init(void) {
    u64 best = 0;
    for (int i = 0; i < 3; i++) { u64 v = calibrate_once(); if (v && (!best || v < best)) best = v; }
    pit_periodic();
    irq_install(0, pit_irq);
    sti();
    if (best < 100000000ULL) {                                 /* fallback: count timer IRQs */
        u64 p0 = pit_ticks; u64 t0 = rdtsc();
        for (u32 i = 0; i < 400000000 && pit_ticks < p0 + 25; i++) cpu_pause();
        best = pit_ticks >= p0 + 25 ? (rdtsc() - t0) * 10 : 2000000000ULL;
    }
    tsc_hz = best;
    tsc_per_us = MAX(tsc_hz / 1000000, 1);
    tsc_boot = rdtsc();
    u64 p0 = pit_ticks;
    for (u64 t = time_us(); time_us() - t < 60000 && pit_ticks < p0 + 3;) cpu_pause();
    irq_alive = pit_ticks >= p0 + 3;
    rtc_read();
}
u64 time_us(void) { return tsc_boot ? (rdtsc() - tsc_boot) / tsc_per_us : 0; }
u64 time_ms(void) { return time_us() / 1000; }
void sleep_ms(u32 ms) { for (u64 t = time_us() + (u64)ms * 1000; time_us() < t;) cpu_pause(); }

/* ---- idle: with nothing to do the processor halts until an interrupt. The timer either ticks 250 times a second, or (tickless)
   is armed before each halt for the moment the next piece of work is due, so that an idle desktop is left alone ---- */
void cpu_idle_init(bool tickless) {
    if (!tickless || !irq_alive) return;
    outb(0x43, 0x30);                                          /* channel 0, mode 0: one interrupt for every count written */
    sleep_ms(1);                                               /* a tick that was already on its way is delivered now, not counted below */
    bool ok = true;
    for (int i = 0; i < 2 && ok; i++) {                        /* keep it only if that interrupt really comes, twice */
        u64 p0 = pit_ticks;
        pit_oneshot(pit_count(2000));
        for (u64 t = time_us(); time_us() - t < 30000 && pit_ticks == p0;) cpu_pause();
        ok = pit_ticks == p0 + 1;
    }
    idle_tickless = ok;
    if (!idle_tickless) pit_periodic();
}
void cpu_idle(u64 until_ms, bool (*pending)(void)) {
    u64 t0 = rdtsc();
    if (!irq_alive) {                                          /* nothing would end a halt: the caller polls */
        for (int i = 0; i < 2000; i++) cpu_pause();
        idle_tsc += rdtsc() - t0;
        return;
    }
    for (;;) {
        /* interrupts stay off from the check to the halt: "sti; hlt" takes an interrupt only once the processor has halted,
           so input that arrives in between ends the halt instead of being slept through */
        cli();
        u64 now = time_us();
        if (now / 1000 >= until_ms || (pending && pending())) break;
        if (idle_tickless) pit_oneshot(pit_count(until_ms - now / 1000 > 1000 ? 1000000 : until_ms * 1000 - now));
        __asm__ volatile("sti; hlt");
    }
    sti();
    idle_tsc += rdtsc() - t0;
}
