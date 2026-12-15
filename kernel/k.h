/* KamenOS kernel - core definitions */
#pragma once
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <stdarg.h>

typedef uint8_t u8; typedef uint16_t u16; typedef uint32_t u32; typedef uint64_t u64;
typedef int8_t i8; typedef int16_t i16; typedef int32_t i32; typedef int64_t i64;

#define KAMENOS_VERSION "1.0"
#define ARRAY_LEN(a) ((int)(sizeof(a) / sizeof((a)[0])))
#define MIN(a, b) ((a) < (b) ? (a) : (b))
#define MAX(a, b) ((a) > (b) ? (a) : (b))
#define CLAMP(v, lo, hi) ((v) < (lo) ? (lo) : (v) > (hi) ? (hi) : (v))
#define PACKED __attribute__((packed))

/* ---- port and cpu primitives ---- */
static inline void outb(u16 p, u8 v) { __asm__ volatile("outb %0,%1" : : "a"(v), "Nd"(p)); }
static inline void outw(u16 p, u16 v) { __asm__ volatile("outw %0,%1" : : "a"(v), "Nd"(p)); }
static inline void outl(u16 p, u32 v) { __asm__ volatile("outl %0,%1" : : "a"(v), "Nd"(p)); }
static inline u8 inb(u16 p) { u8 v; __asm__ volatile("inb %1,%0" : "=a"(v) : "Nd"(p)); return v; }
static inline u16 inw(u16 p) { u16 v; __asm__ volatile("inw %1,%0" : "=a"(v) : "Nd"(p)); return v; }
static inline u32 inl(u16 p) { u32 v; __asm__ volatile("inl %1,%0" : "=a"(v) : "Nd"(p)); return v; }
static inline void io_wait(void) { outb(0x80, 0); }
static inline void cli(void) { __asm__ volatile("cli"); }
static inline void sti(void) { __asm__ volatile("sti"); }
static inline void cpu_pause(void) { __asm__ volatile("pause"); }
static inline u64 rdtsc(void) { u32 a, d; __asm__ volatile("rdtsc" : "=a"(a), "=d"(d)); return ((u64)d << 32) | a; }
static inline u64 irq_save(void) { u64 f; __asm__ volatile("pushfq; popq %0; cli" : "=r"(f)); return f; }
static inline void irq_restore(u64 f) { if (f & 0x200) sti(); }

/* ---- lib.c ---- */
void *memcpy(void *d, const void *s, size_t n);
void *memmove(void *d, const void *s, size_t n);
void *memset(void *d, int c, size_t n);
int utf8_dec(const char **s);          /* decode one code point and advance */
int utf8_enc(char *out, int cp);       /* returns byte count (1..3) */
int utf8_prev(const char *s, int i);   /* byte index of the previous code point */
int utf8_next(const char *s, int i);
void memset32(u32 *d, u32 v, size_t n);
int memcmp(const void *a, const void *b, size_t n);
size_t strlen(const char *s);
int strcmp(const char *a, const char *b);
int strncmp(const char *a, const char *b, size_t n);
int strcasecmp(const char *a, const char *b);
char *strcpy(char *d, const char *s);
size_t strlcpy(char *d, const char *s, size_t cap);
size_t strlcat(char *d, const char *s, size_t cap);
char *strchr(const char *s, int c);
char *strrchr(const char *s, int c);
char *strstr(const char *h, const char *n);
long atol(const char *s);
u32 parse_hex(const char *s);
int kvsnprintf(char *buf, size_t cap, const char *fmt, va_list ap);
int ksnprintf(char *buf, size_t cap, const char *fmt, ...) __attribute__((format(printf, 3, 4)));
void klog(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
void panic(const char *fmt, ...) __attribute__((format(printf, 1, 2), noreturn));
extern char klog_buf[];
extern u32 klog_len;
void serial_init(void);
u32 krand(void);

/* ---- mm.c ---- */
struct limine_memmap_response;
void mm_init(struct limine_memmap_response *mm, u64 hhdm);
void *kmalloc(size_t n);
void *kmalloc_try(size_t n);
void *kzalloc(size_t n);
void *krealloc(void *p, size_t n);
void kfree(void *p);
void *kalloc_pages(int n);            /* permanent, zeroed, page aligned, below 4 GiB */
u64 virt_to_phys(void *v);            /* heap / page pool memory only */
void *phys_to_virt(u64 p);
void *phys_map(u64 phys, u64 len);    /* map device or firmware memory */
extern u64 mm_ram_bytes, mm_total_bytes, mm_heap_bytes, mm_used_bytes;   /* installed, left free by the boot loader, given to the heap, allocated */

/* ---- cpu.c ---- */
struct regs {
    u64 r15, r14, r13, r12, r11, r10, r9, r8, rbp, rdi, rsi, rdx, rcx, rbx, rax;
    u64 vec, err, rip, cs, rflags, rsp, ss;
};
struct datetime { int year, mon, day, hour, min, sec, wday; };
void cpu_init(void);
void irq_install(int irq, void (*fn)(void));
void time_init(void);
u64 time_us(void);
u64 time_ms(void);
void sleep_ms(u32 ms);
void cpu_idle_init(bool tickless);      /* tickless: arm the timer for the next deadline instead of letting it tick; kept only if the timer can do it */
void cpu_idle(u64 until_ms, bool (*pending)(void));   /* sleep until then or until an interrupt; not at all when pending() reports work */
u64 clock_epoch(void);                 /* seconds since 1970, local time */
u64 clock_epoch_at(u64 ms);            /* the same for a moment on the time_ms() clock */
void epoch_to_date(u64 t, struct datetime *d);
extern volatile u64 pit_ticks;
extern u64 tsc_hz, idle_tsc;
extern bool irq_alive, idle_tickless;
extern char cpu_brand[64], cpu_vendor[16];
extern int tz_offset_min;

/* ---- hw.c ---- */
struct pcidev { u8 bus, dev, fn, cls, sub, progif, irq, hdr; u16 vendor, device; u32 bar[6]; };
extern struct pcidev pci_devs[96];
extern int pci_ndevs;
void pci_init(void);
u32 pci_r32(struct pcidev *d, int off);
void pci_w32(struct pcidev *d, int off, u32 v);
u16 pci_r16(struct pcidev *d, int off);
void pci_w16(struct pcidev *d, int off, u16 v);
u64 pci_bar(struct pcidev *d, int i, bool *is_io);
u64 pci_bar_size(struct pcidev *d, int i);       /* of a memory BAR; 0 if there is none */
void pci_enable(struct pcidev *d);
struct pcidev *pci_find_class(int cls, int sub, int nth);
struct pcidev *pci_find_id(u16 vendor, u16 device);
const char *pci_vendor_name(u16 vendor);
const char *pci_class_name(int cls, int sub);
void acpi_init(u64 rsdp);
void sys_poweroff(void);
void sys_reboot(void);
extern const char *firmware_name;

/* ---- ps2.c ---- */
enum {
    K_UP = 0xE000, K_DOWN, K_LEFT, K_RIGHT, K_HOME, K_END, K_PGUP, K_PGDN, K_INS, K_DEL,
    K_F1, K_F2, K_F3, K_F4, K_F5, K_F6, K_F7, K_F8, K_F9, K_F10, K_F11, K_F12,
    K_SHIFT, K_CTRL, K_ALT, K_SUPER, K_CAPS, K_MENU
};
enum { MOD_SHIFT = 1, MOD_CTRL = 2, MOD_ALT = 4, MOD_SUPER = 8 };
typedef struct { u16 code; u8 mods; u8 down; } kev_t;   /* code: ASCII or K_* */
void ps2_init(bool irqs);              /* irqs: have the controller raise IRQ 1 and 12; input is found by polling as well, in case they never come */
void ps2_poll(void);
bool ps2_pending(void);                /* an interrupt has fetched input that ps2_poll has not looked at yet */
bool ps2_wakes(void);                  /* input ends a sleep: the interrupts are on and have not been seen to go missing */
u64 ps2_next_wake(void);               /* when ps2_poll next has something to do without new input (key repeat), or WAKE_NEVER */
bool kbd_get(kev_t *e);
void mouse_get(int *dx, int *dy, int *fdx, int *fdy, int *buttons, int *wheel);   /* fd*: the share of d* that arrived in fast packets */
extern bool ps2_has_mouse, ps2_has_wheel;
extern int kbd_layout;                 /* 0 US, 1 Russian, 2 Dvorak */
extern int kbd_layout_alt;             /* layout toggled with Alt+Shift, -1 = none */
void kbd_set_repeat(int delay_ms, int rate_hz);
extern u8 kbd_mods;
void input_key(u16 sc, bool down);     /* input that did not come through the PS/2 controller: a set 1 scancode, bit 8 for the E0 keys */
void input_mouse(int dx, int dy, int wheel);
void input_buttons(int held);

/* ---- usb.c ---- */
void usb_init(void);
void usb_poll(void);                   /* looks for reports and, now and then, for devices plugged in or pulled out */
u64 usb_next_wake(void);               /* when usb_poll next has something to do, or WAKE_NEVER */

/* ---- main.c ---- */
extern u64 boot_fb_w, boot_fb_h;
void sys_pump(void);                   /* run one iteration of the system loop */
