/*
 * Cortex-M startup for S3NRN82 firmware.
 * Loaded at 0x2000. Stack at 0x20003000.
 *
 * Minimal vector table: just SP + reset.
 * No interrupts used (polling mode).
 */

    .syntax unified
    .cpu cortex-m0
    .thumb

    .section .vectors, "ax"
    .align 2
    .global _vectors

_vectors:
    .word   0x20003000      /* Initial stack pointer */
    .word   _reset + 1      /* Reset handler (Thumb) */
    .word   _hang + 1       /* NMI */
    .word   _hang + 1       /* HardFault */
    /* Remaining vectors: not used, fill with hang */
    .word   _hang + 1       /* MemManage */
    .word   _hang + 1       /* BusFault */
    .word   _hang + 1       /* UsageFault */
    .word   0               /* Reserved */
    .word   0               /* Reserved */
    .word   0               /* Reserved */
    .word   0               /* Reserved */
    .word   _hang + 1       /* SVCall */
    .word   _hang + 1       /* Debug */
    .word   0               /* Reserved */
    .word   _hang + 1       /* PendSV */
    .word   _hang + 1       /* SysTick */

    .section .text
    .align 2
    .global _reset
    .thumb_func

_reset:
    /* Zero BSS */
    ldr     r0, =_sbss
    ldr     r1, =_ebss
    movs    r2, #0
.Lzero_bss:
    cmp     r0, r1
    bge     .Ldone_bss
    str     r2, [r0]
    adds    r0, #4
    b       .Lzero_bss
.Ldone_bss:

    /* Call main */
    bl      main

    /* Should never return; hang if it does */
_hang:
    b       _hang

    .end
