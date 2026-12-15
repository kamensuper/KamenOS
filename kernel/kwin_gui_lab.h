#pragma once
void kwin_gui_lab(void);
void kwin_viewer_lab(void);
struct blkdev;
void kwin_reader_lab(const struct blkdev *boot_ram);
void kwin_finder_lab(const struct blkdev *boot_ram);
