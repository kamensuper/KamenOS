/* The first instruction cannot write its own original first byte back to
   the RX text page. Expected: write #PF at entry, not #UD afterwards. */
.intel_syntax noprefix
.text
entry:
    mov BYTE PTR [rip + entry], 0xc6
    ud2
