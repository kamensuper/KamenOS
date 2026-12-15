/* Single polled Ethernet interface. Descriptor rings and their buffers live
   in the DMA pool for the lifetime of the device. No interrupt handler can
   reenter the stack, and we never wait for a transmit completion in the UI. */
#include "nic.h"

enum { N = 64, BUF = 2048 };
typedef struct { u64 addr; u16 len, check; u8 status, error; u16 vlan; } intel_rx;
typedef struct { u64 addr; u16 len; u8 off, cmd, status, start; u16 special; } intel_tx;
typedef struct { u32 flags, vlan; u64 addr; } rtl_desc;
static volatile u8 *reg;
static volatile intel_rx *ir;
static volatile intel_tx *it;
static volatile rtl_desc *rr, *rt;
static u8 *rx, *tx;
static int ri, ti;
#define R8(x) (reg[(x)])
#define R16(x) (*(volatile u16 *)(reg + (x)))
#define R32(x) (*(volatile u32 *)(reg + (x)))
#define OWN (1u << 31)
#define EOR(i) ((i) == N - 1 ? 1u << 30 : 0)
static void fence(void) { __asm__ volatile("mfence" ::: "memory"); }
static bool reset(int off, u32 bit) {
    u64 end = time_ms() + 150;
    while ((off ? R8(off) : R32(0)) & bit) { if (time_ms() >= end) return false; cpu_pause(); }
    return true;
}
static bool e1000(u8 *mac) {
    R32(0xd8) = ~0u; R32(0) |= 1u << 26;
    if (!reset(0, 1u << 26)) return false;
    sleep_ms(10);
    R32(0xd8) = ~0u; (void)R32(0xc0);
    u32 lo = R32(0x5400), hi = R32(0x5404);
    memcpy(mac, &lo, 4); memcpy(mac + 4, &hi, 2);
    R32(0x5404) = hi | 0x80000000u;
    R32(0) = (R32(0) & ~(1u << 3)) | 1u << 6; /* bring link up */
    ir = kalloc_pages(1); it = kalloc_pages(1);
    for (int i = 0; i < N; i++) {
        ir[i].addr = virt_to_phys(rx + i * BUF);
        it[i].addr = virt_to_phys(tx + i * BUF); it[i].status = 1;
    }
    fence();
    R32(0x2800) = virt_to_phys((void *)ir); R32(0x2804) = 0; R32(0x2808) = N * sizeof *ir;
    R32(0x2810) = 0; R32(0x2818) = N - 1;
    R32(0x3800) = virt_to_phys((void *)it); R32(0x3804) = 0; R32(0x3808) = N * sizeof *it;
    R32(0x3810) = 0; R32(0x3818) = 0;
    R32(0x410) = 10 | 8 << 10 | 6 << 20;
    R32(0x400) = 2 | 8 | 15 << 4 | 64 << 12;
    R32(0x100) = 2 | 1 << 15 | 1 << 26; /* enable, broadcast, strip FCS */
    return true;
}
static bool rtl8168(u8 *mac) {
    R16(0x3c) = 0; R8(0x37) = 0x10;
    if (!reset(0x37, 0x10)) return false;
    for (int i = 0; i < 6; i++) mac[i] = R8(i);
    rr = kalloc_pages(1); rt = kalloc_pages(1);
    for (int i = 0; i < N; i++) {
        rr[i].addr = virt_to_phys(rx + i * BUF); rr[i].flags = OWN | EOR(i) | BUF;
        rt[i].addr = virt_to_phys(tx + i * BUF); rt[i].flags = EOR(i);
    }
    fence();
    R8(0x50) = 0xc0; R16(0x3c) = 0; R16(0x3e) = 0xffff;
    R8(0x6f) |= 0xc0; /* PHY power */
    R32(0x24) = 0; R32(0x20) = virt_to_phys((void *)rt);
    R32(0xe8) = 0; R32(0xe4) = virt_to_phys((void *)rr);
    R16(0xda) = 1522; R8(0xec) = 0x3f;
    R16(0xe0) = (R16(0xe0) & ~0x60) | 0x08;
    R32(0x40) = 0x03000700; R32(0x44) = (R32(0x44) & 0xff7e1880u) | 0xe70a;
    R8(0x37) = 0x0c; R8(0x50) = 0;
    return true;
}
const char *nic_start(u8 *mac) {
    struct pcidev *p = pci_find_id(0x8086, 0x100e);
    bool intel = p != NULL, io;
    if (!p) p = pci_find_id(0x10ec, 0x8168);
    if (!p) return NULL;
    int bar = intel ? 0 : 2;
    u64 addr = pci_bar(p, bar, &io), size = pci_bar_size(p, bar);
    if (io || !addr || size < (intel ? 0x6000 : 256)) return NULL;
    pci_w16(p, 4, pci_r16(p, 4) | 0x406);
    reg = phys_map(addr, size);
    rx = kalloc_pages(N * BUF / 4096); tx = kalloc_pages(N * BUF / 4096);
    if (!(intel ? e1000(mac) : rtl8168(mac)) || (mac[0] & 1) || !memcmp(mac, "\0\0\0\0\0", 6)) {
        klog("net: Ethernet reset or MAC read failed"); reg = NULL; return NULL;
    }
    return intel ? "Intel 82540EM" : "Realtek RTL8168";
}
bool nic_link(void) { return reg && (ir ? (R32(8) & 2) : (R8(0x6c) & 2)); }
bool nic_send(const void *frame, int size) {
    if (!reg || size < 14 || size > 1518 || (it ? !(it[ti].status & 1) : (rt[ti].flags & OWN))) return false;
    u8 *dst = tx + ti * BUF; memcpy(dst, frame, size);
    if (size < 60) { memset(dst + size, 0, 60 - size); size = 60; }
    if (it) {
        it[ti].len = size; it[ti].cmd = 0x0b; it[ti].status = 0;
        fence(); ti = (ti + 1) % N; R32(0x3818) = ti;
    } else {
        rt[ti].vlan = 0; fence(); rt[ti].flags = OWN | EOR(ti) | 3u << 28 | size;
        fence(); ti = (ti + 1) % N; R8(0x38) = 0x40;
    }
    return true;
}
int nic_receive(u8 *frame) {
    int n;
    if (ir) {
        if (!(ir[ri].status & 1)) return 0;
        fence(); n = (ir[ri].status & 2) && !(ir[ri].error & 0x97) ? ir[ri].len : -1;
    } else {
        u32 f = rr[ri].flags;
        if (f & OWN) return 0;
        fence(); n = (f & 0x30000000) == 0x30000000 && !(f & (1u << 21)) ? (int)(f & 0x3fff) - 4 : -1;
    }
    if (n < 14 || n > 1518) n = -1;
    else memcpy(frame, rx + ri * BUF, n);
    fence();
    if (ir) { ir[ri].status = 0; fence(); R32(0x2818) = ri; }
    else { rr[ri].vlan = 0; rr[ri].flags = OWN | EOR(ri) | BUF; }
    ri = (ri + 1) % N; return n;
}
