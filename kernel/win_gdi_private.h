/* Private split between the native window host and device contexts. */
#pragma once
#include "desk.h"
#include "win_gui.h"
#include "win_gdi.h"
surf_t *kwg_backing(u64 hwnd);       /* never exposed to the Win32 program */
void kwg_dirty(u64 hwnd);
void kwg_release_objects(u64 hwnd);   /* 0 drops the entire process */
