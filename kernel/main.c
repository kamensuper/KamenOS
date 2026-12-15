/* KamenOS kernel - entry point, bring-up and the desktop main loop */
#include "desk.h"
#include "web.h"
#include "kwin_probe.h"
#include "kwin_gui_lab.h"
#include "kwin_memory_lab.h"
#ifdef KWIN_APISET_LAB_ENABLED
#include "../compat/apiset/kwin_apiset_lab.h"
#endif
#ifdef KWIN_TLS_LAB_ENABLED
#include "../compat/tls/kwin_tls_lab.h"
#endif
#ifdef KWIN_LIFE_LAB_ENABLED
#include "../compat/lifecycle/kwin_life_lab.h"
#endif
#ifdef KWIN_DLL_LAB_ENABLED
#include "../compat/dll/kwin_dll_lab.h"
#endif
#include <limine.h>

__attribute__((used, section(".limine_requests_start"))) static volatile LIMINE_REQUESTS_START_MARKER;
__attribute__((used, section(".limine_requests"))) static volatile LIMINE_BASE_REVISION(3);
#define REQ __attribute__((used, section(".limine_requests"))) static volatile
REQ struct limine_framebuffer_request fb_req = { .id = LIMINE_FRAMEBUFFER_REQUEST, .revision = 0 };
REQ struct limine_memmap_request mm_req = { .id = LIMINE_MEMMAP_REQUEST, .revision = 0 };
REQ struct limine_hhdm_request hhdm_req = { .id = LIMINE_HHDM_REQUEST, .revision = 0 };
REQ struct limine_module_request mod_req = { .id = LIMINE_MODULE_REQUEST, .revision = 0 };
REQ struct limine_rsdp_request rsdp_req = { .id = LIMINE_RSDP_REQUEST, .revision = 0 };
REQ struct limine_executable_file_request kfile_req = { .id = LIMINE_EXECUTABLE_FILE_REQUEST, .revision = 0 };
REQ struct limine_firmware_type_request fw_req = { .id = LIMINE_FIRMWARE_TYPE_REQUEST, .revision = 0 };
REQ struct limine_stack_size_request stack_req = { .id = LIMINE_STACK_SIZE_REQUEST, .revision = 0, .stack_size = 512 * 1024 };
__attribute__((used, section(".limine_requests_end"))) static volatile LIMINE_REQUESTS_END_MARKER;

u64 boot_fb_w, boot_fb_h;
static blkdev_t ramdev;
ffs_t *rootfs;
static bool usb_expected;
const char *storage_status(void) {
    if (rootfs->dev == &ramdev) return "Live session - RAM only";
    if (rootfs->dev->failed) return "USB offline - saves stopped";
    return rootfs->dev->dirty ? "USB - changes pending" : "USB - up to date";
}
int storage_sync(void) {
    int settings = set_flush_pending();
    int r = vfs_sync();
    return r ? r : settings;
}
static bool storage_tick(void) {
    static u64 due;
    static bool reported;
    blkdev_t *d = rootfs->dev;
    if (d == &ramdev || reported) return false;
    if (!d->dirty) due = 0;
    else if (!due) due = time_ms() + 1000;
    else if (!d->failed && time_ms() >= due) {
        int more = ffs_writeback(rootfs, 2);
        if (more > 0) return true;    /* process input between batches */
        if (more < 0 || vfs_sync()) d->failed = true;
        due = 0;
    }
    if (d->failed) {
        reported = true;
        klog("storage: USB offline; writes stopped");
        dlg_message(NULL, "USB storage offline", "The boot drive stopped responding or a disk check failed. Saving has stopped. Recent changes may be missing. Keep open documents visible until you have copied your work.", IC_WARN);
    }
    return false;
}
static int ram_rd(blkdev_t *d, u64 b, u32 n, void *buf) { memcpy(buf, d->mem + b * FFS_BS, (size_t)n * FFS_BS); return 0; }
static int ram_wr(blkdev_t *d, u64 b, u32 n, const void *buf) { memcpy(d->mem + b * FFS_BS, buf, (size_t)n * FFS_BS); return 0; }

void sys_pump(void) { usb_poll(); ps2_poll(); net_poll(); }
static bool safe_idle;                                              /* the boot menu's fallback: timer tick, polled input and a pass of the loop on every tick, as before */

static void boot_screen(void) {
    font_t *big = font_get(FACE_SANS, true, 32), *f = font_get(FACE_SANS, false, 14), *m = font_get(FACE_MONO, false, 12);
    gfx_vgrad(&screen, R(0, 0, screen.w, screen.h), RGB(86, 82, 78), RGB(28, 26, 25));
    gfx_icon(&screen, 48, 40, 64, IC_LOGO);
    gfx_text(&screen, 128, 46, "KamenOS " KAMENOS_VERSION, big, 0xFFFFFF);
    gfx_text(&screen, 130, 88, "boot log \xE2\x80\x94 \xD0\xBF\xD1\x80\xD0\xB8\xD0\xB2\xD0\xB5\xD1\x82, \xD0\xBC\xD0\xB8\xD1\x80", f, RGB(224, 218, 208));
    for (int i = 0; i < IC_COUNT; i++) gfx_icon(&screen, 48 + (i % 20) * 44, 136 + (i / 20) * 44, 32, i);
    rect_t box = R(48, 240, MIN(screen.w - 96, 900), screen.h - 290);
    gfx_shadow(&screen, box, 14, 120);
    gfx_rrect(&screen, box, 8, RGB(250, 250, 252), RGB(232, 235, 240));
    gfx_rframe(&screen, box, 8, RGB(120, 130, 146));
    int y = box.y + 10;
    for (const char *l = klog_buf; *l && y < box.y + box.h - 16;) {
        const char *nl = strchr(l, '\n'); int n = nl ? (int)(nl - l) : (int)strlen(l);
        gfx_textn(&screen, box.x + 12, y, l, MIN(n, text_fit(m, l, box.w - 24)), m, RGB(40, 48, 60));
        y += font_h(m) + 1; l += n + (nl ? 1 : 0);
    }
    gfx_cursor(&screen, box.x + box.w - 60, box.y + 30, CUR_ARROW, 1, false);
    gfx_present(R(0, 0, screen.w, screen.h));
}

static bool boot_token(const char *line, const char *token) {
    const size_t n = strlen(token);
    for (const char *p = line; *p;) {
        while (*p == ' ' || *p == '\t') ++p;
        const char *end = p;
        while (*end && *end != ' ' && *end != '\t') ++end;
        if ((size_t)(end - p) == n && !memcmp(p, token, n)) return true;
        p = end;
    }
    return false;
}

void kmain(void) {
    serial_init();
    cpu_init();
    if (!LIMINE_BASE_REVISION_SUPPORTED || !mm_req.response || !hhdm_req.response || !fb_req.response || !fb_req.response->framebuffer_count)
        for (;;) __asm__ volatile("cli; hlt");
    u64 hhdm = hhdm_req.response->offset;
    mm_init(mm_req.response, hhdm);
    struct limine_framebuffer *fb = fb_req.response->framebuffers[0];
    boot_fb_w = fb->width; boot_fb_h = fb->height;
    gfx_init(fb);
    time_init();
    firmware_name = !fw_req.response ? "unknown" : fw_req.response->firmware_type == LIMINE_FIRMWARE_TYPE_UEFI64 ? "UEFI (64-bit)" :
                    fw_req.response->firmware_type == LIMINE_FIRMWARE_TYPE_UEFI32 ? "UEFI (32-bit)" : "legacy BIOS";
    klog("KamenOS %s starting, firmware: %s", KAMENOS_VERSION, firmware_name);
    klog("cpu: %s (%s), tsc %lu MHz, timer irq %s", cpu_brand, cpu_vendor, tsc_hz / 1000000, irq_alive ? "alive" : "DEAD - polling");
    klog("mem: %lu MiB installed, %lu MiB usable, heap %lu MiB", mm_ram_bytes >> 20, mm_total_bytes >> 20, mm_heap_bytes >> 20);
    klog("video: %dx%d, %d bpp, pitch %lu", screen.w, screen.h, fb->bpp, fb->pitch);
    const char *cmdline = kfile_req.response && kfile_req.response->executable_file->cmdline ? kfile_req.response->executable_file->cmdline : "";
    klog("cmdline: \"%s\"", cmdline);
    if (boot_token(cmdline, "kwin-probe")) kwin_probe_run(boot_token(cmdline, "kwin-protect"));
#ifdef KWIN_DLL_LAB_ENABLED
    if (boot_token(cmdline, "kwin-dll")) kwin_dll_lab();
#endif
#ifdef KWIN_LIFE_LAB_ENABLED
    if (boot_token(cmdline, "kwin-life")) kwin_life_lab();
#endif
#ifdef KWIN_TLS_LAB_ENABLED
    if (boot_token(cmdline, "kwin-tls")) kwin_tls_lab();
#endif
    if (boot_token(cmdline, "kwin-memory")) kwin_memory_lab();
#ifdef KWIN_THREAD_LAB_ENABLED
    extern void kwin_thread_lab(void);
    if (boot_token(cmdline, "kwin-threads")) kwin_thread_lab();
#endif
#ifdef KWIN_APISET_LAB_ENABLED
    if (boot_token(cmdline, "kwin-apiset")) kwin_apiset_lab();
#endif
#ifdef KWIN_NATIVE_TLS_LAB_ENABLED
    extern void kwin_native_tls_lab(void);
    if (boot_token(cmdline, "kwin-native-tls")) kwin_native_tls_lab();
#endif
#ifdef KWIN_PIPE_LAB_ENABLED
    extern void kwin_pipe_lab(void);
    if (boot_token(cmdline, "kwin-pipes")) kwin_pipe_lab();
#endif
#ifdef KWIN_FIREFOX_ENABLED
    extern void kwin_firefox_attempt(void);
#ifdef KWIN_FF_EXE_ENABLED
#ifndef KWIN_FF_GUI_ENABLED
    if (boot_token(cmdline, "kwin-ff-exe")) kwin_firefox_attempt();
#endif
#elif defined(KWIN_FF_MOZ_ENABLED)
    if (boot_token(cmdline, "kwin-ff-moz")) kwin_firefox_attempt();
#elif defined(KWIN_FF_TRIO_ENABLED)
    if (boot_token(cmdline, "kwin-ff-trio")) kwin_firefox_attempt();
#elif defined(KWIN_FF_DUO_ENABLED)
    if (boot_token(cmdline, "kwin-ff-duo")) kwin_firefox_attempt();
#elif defined(KWIN_FF_LEAF_ENABLED)
    if (boot_token(cmdline, "kwin-ff-leaf")) kwin_firefox_attempt();
#else
    if (boot_token(cmdline, "kwin-firefox")) kwin_firefox_attempt();
#endif
#endif
    pci_init();
    for (int i = 0; i < pci_ndevs; i++) {
        struct pcidev *p = &pci_devs[i];
        klog("pci %02x:%02x.%d %04x:%04x %s - %s", p->bus, p->dev, p->fn, p->vendor, p->device, pci_vendor_name(p->vendor), pci_class_name(p->cls, p->sub));
    }
    u64 rsdp = rsdp_req.response ? (u64)rsdp_req.response->address : 0;
    if (rsdp >= hhdm) rsdp -= hhdm;
    acpi_init(rsdp);
    safe_idle = strstr(cmdline, "safeidle") != NULL;
    ps2_init(!safe_idle && irq_alive);
    if (mod_req.response && mod_req.response->module_count == 2) {
        struct limine_file *marker = mod_req.response->modules[1];
        usb_expected = true;
        msc_begin(marker->address, marker->size);
    }
    usb_init();
    cpu_idle_init(!safe_idle && ps2_wakes());                       /* without input interrupts the tick is what notices input */
    klog("idle: %s", idle_tickless ? "timer armed for the next deadline (55 ms at most)" : irq_alive ? "250 Hz timer tick" : "no timer interrupt, busy polling");
    strlcpy(ramdev.name, "ram0", sizeof ramdev.name); ramdev.read = ram_rd; ramdev.write = ram_wr;
    blkdev_t *drive = msc_boot_disk();
    if (drive) {
        rootfs = ffs_mount(drive);
        ffs_stat_t st;
        if (rootfs && (rootfs->sb.total_blocks != drive->nblocks || strcmp(rootfs->sb.label, "kamenos-usb") ||
            ffs_stat(rootfs, "/", &st) || st.type != FFS_T_DIR)) rootfs = NULL;
        if (rootfs) klog("storage: persistent USB root, %lu MiB, %lu blocks free", drive->nblocks / 256, rootfs->sb.free_blocks);
        else klog("storage: USB root could not be mounted; no repair or format attempted");
    }
    if (!rootfs && mod_req.response && mod_req.response->module_count) {
        struct limine_file *m = mod_req.response->modules[0];
        strlcpy(ramdev.model, "boot image (RAM)", sizeof ramdev.model);
        ramdev.mem = m->address; ramdev.nblocks = m->size / FFS_BS;
        rootfs = ffs_mount(&ramdev);
        if (rootfs) klog("falsfs: mounted \"%s\" from ram0, %lu of %lu blocks free", rootfs->sb.label, rootfs->sb.free_blocks, rootfs->sb.total_blocks);
        else klog("falsfs: the boot image is not a FalsFS volume");
    }
    if (!rootfs) {                                                  /* still reach a usable desktop: an empty volume in memory */
        strlcpy(ramdev.model, "empty volume (RAM)", sizeof ramdev.model);
        ramdev.nblocks = 4096; ramdev.mem = kzalloc(ramdev.nblocks * FFS_BS);
        if (ffs_format(&ramdev, "kamenos-ram") || !(rootfs = ffs_mount(&ramdev))) panic("could not create a root filesystem in memory");
        klog("falsfs: using an empty 16 MiB volume in memory; nothing from the boot image is available");
    }
    vfs_mount("/", rootfs);
    cfg_load();
    net_init();
    if (strstr(cmdline, "verbose")) { boot_screen(); sleep_ms(8000); }
    wm_init();
    shell_init();
    if (rootfs->dev == &ramdev && usb_expected)
        dlg_message(NULL, "Live session", "The paired USB data partition is unavailable. This session uses RAM. Files and settings will be lost on shutdown. See System Log for details.", IC_WARN);
    else notify(rootfs->dev == &ramdev ? "Live session: files and settings are temporary" : "Saving files and settings to the boot USB");
    klog("desktop: started at %dx%d, theme \"%s\"", screen.w, screen.h, theme_names[cfg.theme]);
#if defined(KWIN_FF_EXE_ENABLED) && defined(KWIN_FF_GUI_ENABLED)
    /* Only the desktop profile defers the exact EXE command. All signed
     * preparation, privilege and provenance checks stay in the launcher. */
    if (boot_token(cmdline, "kwin-ff-exe")) kwin_firefox_attempt();
#endif
    bool finder=boot_token(cmdline, "kwin-finder");
    if (finder || boot_token(cmdline, "kwin-reader")) {
        /* Only the sole live RAM boot module can source this fixed snapshot. */
        if (!usb_expected && rootfs->dev==&ramdev && mod_req.response &&
            mod_req.response->module_count==1 && mod_req.response->modules[0]->address==ramdev.mem) {
            if (finder) kwin_finder_lab(&ramdev);
            else kwin_reader_lab(&ramdev);
        } else klog("KWIN-GUI: reader requires the live RAM boot volume");
    } else if (boot_token(cmdline, "kwin-viewer")) kwin_viewer_lab();
    else if (boot_token(cmdline, "kwin-gui")) kwin_gui_lab();
    for (;;) {
        sys_pump();
        wm_input();
        bool worked = term_schedule();
        wm_tick();
        u64 until = MIN(MIN(wm_next_wake(), ps2_next_wake()), usb_next_wake());
        until = MIN(until, net_wake());
        wm_compose();
        if (storage_tick() || worked) continue;
        if (safe_idle || !ps2_wakes()) until = MIN(until, time_ms() + 4);       /* no input interrupts, or they went missing: look for input as often as the tick did */
        cpu_idle(until, ps2_pending);
    }
}
