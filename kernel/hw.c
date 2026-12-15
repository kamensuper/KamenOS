/* KamenOS kernel - PCI bus, ACPI power management, local APIC wiring */
#include "k.h"

struct pcidev pci_devs[96];
int pci_ndevs;
const char *firmware_name = "unknown";

static u32 cfg_addr(int b, int d, int f, int off) { return 0x80000000u | (b << 16) | (d << 11) | (f << 8) | (off & 0xFC); }
static u32 cfg_r32(int b, int d, int f, int off) { outl(0xCF8, cfg_addr(b, d, f, off)); return inl(0xCFC); }
u32 pci_r32(struct pcidev *p, int off) { return cfg_r32(p->bus, p->dev, p->fn, off); }
void pci_w32(struct pcidev *p, int off, u32 v) { outl(0xCF8, cfg_addr(p->bus, p->dev, p->fn, off)); outl(0xCFC, v); }
u16 pci_r16(struct pcidev *p, int off) { return (u16)(pci_r32(p, off) >> ((off & 2) * 8)); }
void pci_w16(struct pcidev *p, int off, u16 v) {
    u32 o = pci_r32(p, off); int sh = (off & 2) * 8;
    pci_w32(p, off, (o & ~(0xFFFFu << sh)) | ((u32)v << sh));
}
u64 pci_bar(struct pcidev *p, int i, bool *is_io) {
    u32 b = p->bar[i];
    if (b & 1) { if (is_io) *is_io = true; return b & ~3u; }
    if (is_io) *is_io = false;
    u64 a = b & ~0xFu;
    if ((b & 6) == 4 && i < 5) a |= (u64)p->bar[i + 1] << 32;
    return a;
}
/* how much address space a memory BAR covers: found by writing all ones and reading back which bits stay. The device must not
   answer at the wrong address meanwhile, so its decoding is off for the moment */
u64 pci_bar_size(struct pcidev *p, int i) {
    int off = 0x10 + i * 4;
    u32 lo = pci_r32(p, off), hi = 0;
    bool wide = (lo & 6) == 4 && i < 5;
    if (lo & 1) return 0;
    u16 cmd = pci_r16(p, 4);
    pci_w16(p, 4, cmd & ~3);
    pci_w32(p, off, 0xFFFFFFFF);
    u64 mask = pci_r32(p, off) & ~0xFu;
    pci_w32(p, off, lo);
    if (wide) {
        hi = pci_r32(p, off + 4);
        pci_w32(p, off + 4, 0xFFFFFFFF);
        mask |= (u64)pci_r32(p, off + 4) << 32;
        pci_w32(p, off + 4, hi);
    } else if (mask) mask |= 0xFFFFFFFF00000000ull;
    pci_w16(p, 4, cmd);
    return mask ? ~mask + 1 : 0;
}
void pci_enable(struct pcidev *p) { pci_w16(p, 4, (pci_r16(p, 4) | 7) & ~0x400); }   /* io + mem + bus master, INTx on */
struct pcidev *pci_find_class(int cls, int sub, int nth) {
    for (int i = 0; i < pci_ndevs; i++)
        if (pci_devs[i].cls == cls && (sub < 0 || pci_devs[i].sub == sub) && nth-- == 0) return &pci_devs[i];
    return NULL;
}
struct pcidev *pci_find_id(u16 v, u16 d) {
    for (int i = 0; i < pci_ndevs; i++) if (pci_devs[i].vendor == v && pci_devs[i].device == d) return &pci_devs[i];
    return NULL;
}
void pci_init(void) {
    for (int b = 0; b < 256; b++) for (int d = 0; d < 32; d++) for (int f = 0; f < 8; f++) {
        u32 id = cfg_r32(b, d, f, 0);
        if ((id & 0xFFFF) == 0xFFFF || (id & 0xFFFF) == 0) { if (!f) break; continue; }
        if (pci_ndevs < ARRAY_LEN(pci_devs)) {
            struct pcidev *p = &pci_devs[pci_ndevs++];
            u32 cl = cfg_r32(b, d, f, 8);
            p->bus = b; p->dev = d; p->fn = f; p->vendor = (u16)id; p->device = (u16)(id >> 16);
            p->cls = cl >> 24; p->sub = cl >> 16; p->progif = cl >> 8;
            p->hdr = (cfg_r32(b, d, f, 0x0C) >> 16) & 0x7F;
            p->irq = (u8)cfg_r32(b, d, f, 0x3C);
            if (p->hdr == 0) for (int i = 0; i < 6; i++) p->bar[i] = cfg_r32(b, d, f, 0x10 + i * 4);
        }
        if (!f && !((cfg_r32(b, d, 0, 0x0C) >> 16) & 0x80)) break;        /* single-function device */
    }
    klog("pci: %d devices", pci_ndevs);
}
const char *pci_vendor_name(u16 v) {
    static const struct { u16 id; const char *n; } t[] = {
        { 0x1022, "AMD" }, { 0x1002, "AMD/ATI" }, { 0x8086, "Intel" }, { 0x10EC, "Realtek" }, { 0x168C, "Qualcomm Atheros" },
        { 0x1969, "Atheros/Attansic" }, { 0x14E4, "Broadcom" }, { 0x14C3, "MediaTek" }, { 0x10DE, "NVIDIA" }, { 0x1AF4, "Red Hat virtio" },
        { 0x1234, "QEMU" }, { 0x1B36, "Red Hat/QEMU" }, { 0x1B21, "ASMedia" }, { 0x15AD, "VMware" }, { 0x80EE, "VirtualBox" }, { 0x1217, "O2 Micro" } };
    for (int i = 0; i < ARRAY_LEN(t); i++) if (t[i].id == v) return t[i].n;
    return "Unknown vendor";
}
const char *pci_class_name(int c, int s) {
    switch (c) {
    case 1: return s == 6 ? "SATA controller (AHCI)" : s == 8 ? "NVMe controller" : s == 1 ? "IDE controller" : "Storage controller";
    case 2: return s == 0 ? "Ethernet controller" : s == 0x80 ? "Wireless network controller" : "Network controller";
    case 3: return "Display controller";
    case 4: return s == 3 ? "HD Audio controller" : "Multimedia device";
    case 5: return "Memory controller";
    case 6: return s == 0 ? "Host bridge" : s == 1 ? "ISA bridge" : s == 4 ? "PCI bridge" : "Bridge";
    case 7: return "Communication controller";
    case 8: return "System peripheral";
    case 0x0C: return s == 3 ? "USB controller" : s == 5 ? "SMBus controller" : "Serial bus controller";
    case 0x0D: return "Wireless controller";
    case 0x10: return "Encryption controller";
    }
    return "Device";
}

/* ---- local APIC: route the legacy PIC through LINT0 (virtual wire), as firmware often leaves it masked ---- */
static u64 rdmsr(u32 m) { u32 a, d; __asm__ volatile("rdmsr" : "=a"(a), "=d"(d) : "c"(m)); return ((u64)d << 32) | a; }
static void wrmsr(u32 m, u64 v) { __asm__ volatile("wrmsr" : : "c"(m), "a"((u32)v), "d"((u32)(v >> 32))); }
static void lapic_virtual_wire(void) {
    u32 a, b, c, d;
    __asm__ volatile("cpuid" : "=a"(a), "=b"(b), "=c"(c), "=d"(d) : "a"(1), "c"(0));
    if (!(d & (1 << 9))) return;
    u64 base = rdmsr(0x1B);
    if (!(base & (1 << 11))) return;                                   /* APIC globally disabled: PIC is wired directly */
    if (base & (1 << 10)) {                                            /* x2APIC */
        wrmsr(0x80F, 0x1FF); wrmsr(0x835, 0x700); wrmsr(0x836, 0x400); wrmsr(0x808, 0);
    } else {
        volatile u32 *l = phys_map(base & 0xFFFFFF000ULL, 0x1000);
        l[0xF0 / 4] = 0x1FF; l[0x350 / 4] = 0x700; l[0x360 / 4] = 0x400; l[0x80 / 4] = 0;
    }
    klog("apic: LINT0 set to ExtINT (%s)", base & (1 << 10) ? "x2apic" : "xapic");
}

/* ---- ACPI: just enough for soft-off and reset ---- */
struct PACKED sdt { char sig[4]; u32 len; u8 rev, sum; char oem[6], oemtab[8]; u32 oemrev, creator, creatorrev; };
static u32 pm1a_cnt, pm1b_cnt, slp_typa, slp_typb, smi_cmd;
static u8 acpi_enable_val, reset_val, reset_space;
static u64 reset_addr;
static bool have_s5, have_reset;
static void *map_table(u64 phys) {
    struct sdt *h = phys_map(phys, sizeof *h);
    u32 len = h->len;
    if (len < sizeof *h || len > (16u << 20)) return NULL;
    return phys_map(phys, len);
}
static void parse_fadt(u8 *f) {
    u32 len = ((struct sdt *)f)->len;
    u64 dsdt = *(u32 *)(f + 40);
    smi_cmd = *(u32 *)(f + 48); acpi_enable_val = f[52];
    pm1a_cnt = *(u32 *)(f + 64); pm1b_cnt = *(u32 *)(f + 68);
    if (len >= 129 && (*(u32 *)(f + 112) & (1 << 10))) {
        reset_space = f[116]; reset_addr = *(u64 *)(f + 120); reset_val = f[128];
        have_reset = reset_space <= 1 && reset_addr;
    }
    if (len >= 148 && *(u64 *)(f + 140)) dsdt = *(u64 *)(f + 140);
    u8 *d = dsdt ? map_table(dsdt) : NULL;
    if (!d) return;
    u32 dl = ((struct sdt *)d)->len;
    for (u32 i = 36; i + 16 < dl; i++) {
        if (memcmp(d + i, "_S5_", 4)) continue;
        if (!(d[i - 1] == 0x08 || (d[i - 2] == 0x08 && d[i - 1] == '\\')) || d[i + 4] != 0x12) continue;
        u8 *p = d + i + 5;
        p += ((*p & 0xC0) >> 6) + 2;
        if (*p == 0x0A) p++;
        slp_typa = (u32)*p << 10; p++;
        if (*p == 0x0A) p++;
        slp_typb = (u32)*p << 10;
        have_s5 = true;
        break;
    }
}
void acpi_init(u64 rsdp_phys) {
    lapic_virtual_wire();
    if (!rsdp_phys) { klog("acpi: no RSDP from the bootloader"); return; }
    u8 *r = phys_map(rsdp_phys, 36);
    if (memcmp(r, "RSD PTR ", 8)) { klog("acpi: bad RSDP signature"); return; }
    bool x = r[15] >= 2 && *(u64 *)(r + 24);
    u8 *root = map_table(x ? *(u64 *)(r + 24) : *(u32 *)(r + 16));
    if (!root) return;
    u32 n = (((struct sdt *)root)->len - 36) / (x ? 8 : 4);
    for (u32 i = 0; i < n; i++) {
        u64 a = x ? *(u64 *)(root + 36 + i * 8) : *(u32 *)(root + 36 + i * 4);
        struct sdt *h = a ? phys_map(a, sizeof *h) : NULL;
        if (h && !memcmp(h->sig, "FACP", 4)) { u8 *f = map_table(a); if (f) parse_fadt(f); }
    }
    klog("acpi: rev %d, %u tables, soft-off %s, reset register %s", r[15], n, have_s5 ? "available" : "unavailable", have_reset ? "available" : "unavailable");
}
void sys_poweroff(void) {
    cli();
    if (have_s5 && pm1a_cnt) {
        if (smi_cmd && acpi_enable_val && !(inw((u16)pm1a_cnt) & 1)) {
            outb((u16)smi_cmd, acpi_enable_val);
            for (int i = 0; i < 300 && !(inw((u16)pm1a_cnt) & 1); i++) sleep_ms(10);
        }
        outw((u16)pm1a_cnt, (u16)(slp_typa | (1 << 13)));
        if (pm1b_cnt) outw((u16)pm1b_cnt, (u16)(slp_typb | (1 << 13)));
        sleep_ms(1500);
    }
    outw(0x604, 0x2000); outw(0xB004, 0x2000); outw(0x4004, 0x3400);     /* emulator fallbacks */
    for (;;) __asm__ volatile("cli; hlt");
}
void sys_reboot(void) {
    cli();
    if (have_reset) {
        if (reset_space == 1) outb((u16)reset_addr, reset_val);
        else *(volatile u8 *)phys_map(reset_addr, 1) = reset_val;
        sleep_ms(200);
    }
    for (int i = 0; i < 1000 && (inb(0x64) & 2); i++) io_wait();
    outb(0x64, 0xFE); sleep_ms(200);
    outb(0xCF9, 0x02); outb(0xCF9, 0x06); sleep_ms(200);
    struct PACKED { u16 l; u64 b; } nul = { 0, 0 };
    __asm__ volatile("lidt %0; int3" : : "m"(nul));
    for (;;) __asm__ volatile("hlt");
}
