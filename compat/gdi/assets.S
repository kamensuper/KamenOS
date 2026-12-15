.section .rodata
.balign 8
.global fonts_bin
fonts_bin:
.incbin "../../build/fonts.bin"
.balign 8
.global icons_bin
icons_bin:
.incbin "../../build/icons.bin"
.section .note.GNU-stack,"",@progbits
