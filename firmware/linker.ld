/*
 * Linker script for S3NRN82 custom firmware.
 * Code at 0x2000 (after 352-byte download header, added by packager).
 * RAM at 0x20000000, stack top 0x20003000 (12 KB).
 */

MEMORY
{
    FLASH (rx)  : ORIGIN = 0x00002000, LENGTH = 148K
    RAM   (rwx) : ORIGIN = 0x20000000, LENGTH = 12K
}

SECTIONS
{
    .vectors : {
        KEEP(*(.vectors))
    } > FLASH

    .text : {
        *(.text*)
        *(.rodata*)
        _etext = .;
    } > FLASH

    .data : AT (_etext) {
        _sdata = .;
        *(.data*)
        _edata = .;
    } > RAM

    .bss : {
        _sbss = .;
        *(.bss*)
        *(COMMON)
        _ebss = .;
    } > RAM

    _stack_top = 0x20003000;
}
