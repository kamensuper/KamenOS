/* Only the two input images are included; all window pixels, layout and
 * navigation are produced by Viewer.exe at runtime using USER32 and GDI. */
.section .rdata,"dr"
.balign 4
.globl viewer_canyon
viewer_canyon:
.incbin "canyon.bgr"
.globl viewer_basalt
viewer_basalt:
.incbin "basalt.bgr"
