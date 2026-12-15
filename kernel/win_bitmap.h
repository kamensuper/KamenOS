/* Private offscreen bitmap primitives. No kernel address leaves the host.
 * Guest DIB pointers name only pages reserved in that process before seal. */
#pragma once
#include "win_gdi_private.h"

typedef struct kwb_image kwb_image;
kwb_image *kwb_new(kwin_vm *vm,int w,int h,u64 bmi_addr,u64 out_bits);
void kwb_delete(kwb_image *im);
surf_t *kwb_surface(kwb_image *im);
bool kwb_sync(kwin_vm *vm,kwb_image *im,bool to_guest);
bool kwb_blit(surf_t *dst,surf_t *src,bool stretch,const u64 a[13]);
int kwb_dib(kwin_vm *vm,surf_t *dst,const u64 a[13]);
/* Object queries and DDB copies; never return a host pointer. */
int kwb_describe(kwin_vm *vm,kwb_image *im,i32 capacity,u64 dest);
int kwb_readback(kwin_vm *vm,kwb_image *im,const u64 a[13]);
kwb_image *kwb_from_raw(kwin_vm *vm,const u64 a[13],bool dib);
