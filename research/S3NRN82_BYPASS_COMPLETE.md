# S3NRN82 NFC Controller — Complete Firmware Bypass Documentation

## Target
- **Chip**: Samsung S3NRN82 (ARM Cortex-M0, Thumb-only, chip-id 0x82)
- **Device**: Samsung Galaxy A10 (SM-A105FN), Magisk 30.7 root
- **Bootloader ROM**: 8192 bytes at 0x0000-0x1FFF (code ends at 0x1D87)
- **Firmware flash**: 0x2000-0x27000 (37 sectors × 4096 bytes = 148KB)
- **RAM**: 0x20000000-0x20003000 (12KB)

## Boot Decision Logic (ROM 0x0152)

The bootloader's firmware validation is remarkably simple — only TWO checks:

```
boot_decision:
  1. hw_init()                           ; initialize clocks, peripherals
  2. if *(0x2000) != 0x5AF00FA5          ; magic word check
       → normal_boot (stock NCI)
  3. if *(0x40022C00) & 1 != 0           ; flash hardware integrity flag
       → normal_boot (stock NCI)
  4. jump to *(0x200C)                   ; CUSTOM FIRMWARE BOOTS!
```

### Magic Word (0x5AF00FA5)
- Must be the first 4 bytes at flash address 0x2000
- Written by the bootloader's FINALIZE command during legitimate flash
- Can also be written via ROM `flash_write()` from shellcode

### Flash Status Register (0x40022C00)
- Hardware-computed ECC/integrity flag at bit 0
- NOT software CRC — no hash/checksum computation exists in ROM
- `hw_init()` clears bits 1-2 (mask 0x06) but NEVER touches bit 0
- Bit 0 is set by hardware at power-on based on flash ECC validation
- After clean flash write via ROM functions → hardware recalculates ECC → bit 0 = 0 ✓

## Signature Verification — HAL-Side Only!

**Critical finding**: The signature verification happens ENTIRELY in the Android HAL (`nfc_nci_sec.so`), NOT in the chip bootloader.

Evidence:
- `SHA1_Init/Update/Final` and `SHA256_Init/Update/Final` are **imported** by `nfc_nci_sec.so`
- Strings `"HASH check..."`, `"signature check..."`, `"HASH checking is succeed"`, `"signature checking is succeed"` all in HAL code
- The 8KB bootloader ROM contains **NO hash/CRC computation code at all**
- The bootloader only checks magic word + flash hardware status

This means: **bypassing the HAL = bypassing ALL cryptographic verification**.

## Bootloader I2C Protocol

### Device Access
```
/dev/sec-nfc                    ; kernel driver character device
ioctl(SEC_NFC_SET_MODE, 2)      ; enter bootloader mode (SEC_NFC_MODE_BOOTLOADER)
ioctl(SEC_NFC_WAKEUP, 1)        ; wake chip
```

### Command Frame Format
```
TX: [CMD | toggle_bit] [SUBCMD] [LEN_LO] [LEN_HI] [PAYLOAD...]
RX: [STATUS] [LEN_LO] [LEN_HI] [DATA...]

Toggle bit: bit 7 of first byte alternates 0x00/0x80 each frame
```

### Bootloader Commands (from exploit_writer.go)

| Command | Bytes | Description |
|---------|-------|-------------|
| GET_INFO | `00 01 00 00` | Get BL version, sector/page sizes |
| ENTER_UPDATE | `80 02 04 00 [addr_lo] [addr_hi] [addr_hi2] 00` | Start firmware download at address |
| SET_ADDRESS | `00 04 04 00 [addr_lo] [addr_hi] [addr_hi2] 00` | Select sector address |
| WRITE_DATA | `02 00 00 01 [256 bytes]` | Write 256-byte page chunk |
| FINALIZE | `80 05 00 00` | Complete update, set magic word, reboot |
| HASH | `02 00 [len] 00 [hash_data]` | Send firmware hash |
| SIGNATURE | `82 00 80 00 [128 bytes RSA]` | Send RSA-1024 signature |

### Firmware Flash Sequence (Legitimate)
```
1. ENTER_UPDATE(addr=0x2000, size=0x8000)
2. Send SHA-256 hash (0x24 bytes)
3. Send RSA-1024 signature (0x84 bytes)
4. For each of 37 sectors:
   a. SET_ADDRESS(sector_addr)
   b. 16 × WRITE_DATA(256 bytes each) = 4096 bytes/sector
5. FINALIZE → bootloader sets magic, reboots
```

## The Exploit — RSA Buffer Overflow

### Vulnerability
The bootloader's RSA signature verification has a stack buffer overflow. By sending a crafted hash + signature, the return address on the stack is overwritten.

### Exploit Steps
```
1. ENTER_UPDATE(addr=0x02A0, size=0x8000)   ; crafted address
2. Send crafted hash (0x14 bytes SHA-1)
3. Send crafted signature (128 bytes)        ; triggers overflow
4. Send shellcode in data chunks (512 bytes) ; lands at RAM 0x20002D74
5. Send LR spray (140 bytes of 0x20002D75)   ; overwrites return address
   → Chip jumps to shellcode!
```

### Shellcode Capabilities (from RAM with full chip access)
- Call ROM `flash_erase_page(addr)` at 0x1035 to erase flash pages
- Call ROM `flash_write(dest, src, count)` at 0x1009 to write flash
- Call ROM `boot_decision()` at 0x0153 to reboot into custom firmware
- Access all peripherals: I2C, NFC radio, GPIO, flash controller

## Custom Firmware Format

```
Offset  Content
0x00    0x5AF00FA5          ; magic word (REQUIRED for boot_decision)
0x04    Reset vector        ; Thumb address (bit 0 must be 1)
0x08    NMI handler
0x0C    HardFault handler
0x10+   Code                ; ARM Cortex-M0 Thumb instructions
```

### Memory Map for Custom Firmware
```
0x0000-0x1FFF  Bootloader ROM (read-only, always present)
0x2000-0x27000 Firmware flash (custom code lives here)
0x20000000     RAM base
0x20003000     RAM top (stack pointer)
0x40020000     PMU registers
0x40022000     Flash config registers
0x40022C00     Flash status register
0x40023000     Flash config 2
0x50021000     GPIO/NFC mailbox
0x50030000     NFC peripheral
```

### Key ROM Functions (Discovered via RE)
```
0x00C1 (Thumb) hw_init()           ; clock + peripheral init
0x0153 (Thumb) boot_decision()     ; firmware validation entry
0x0331 (Thumb) normal_boot()       ; stock NCI firmware startup
0x0E0B (Thumb) i2c_init()          ; I2C slave controller setup
0x0EB3 (Thumb) i2c_write(buf,cnt)  ; I2C TX + IRQ assert/deassert
0x0F09 (Thumb) i2c_read(buf,cnt)   ; I2C RX from FIFO
0x0F3D (Thumb) wait_for_data(timeout) ; poll RX ready
0x1009 (Thumb) flash_write(dest,src,n) ; write n words to flash
0x1035 (Thumb) flash_erase_page(addr)  ; erase one 512-byte page
0x19DF (Thumb) deassert_irq()      ; clear bit 1 of 0x40022C00
```

## Three Bypass Strategies

### Strategy 1: Exploit Path (PROVEN WORKING)
**Feasibility: 100% — already implemented and tested**

1. Enter bootloader mode via kernel driver
2. Trigger RSA buffer overflow
3. Execute shellcode: erase → write custom FW → set magic
4. Reboot → boot_decision passes → custom code runs

Existing tools: `exploit_writer.go` (s3nrn82_exploit/)

### Strategy 2: HAL Patch Path
**Feasibility: HIGH — requires Magisk module**

1. Patch `nfc_nci_sec.so` to skip signature verification
2. Use normal SEN4 firmware download protocol
3. HAL sends firmware data, bootloader writes + sets magic
4. Reboot → boot_decision passes

Advantages: Uses legitimate flash path, no exploit needed
Disadvantages: HAL patching complexity, Samsung updates may break it

### Strategy 3: Direct I2C Path
**Feasibility: MEDIUM — requires custom kernel interaction**

1. Open `/dev/sec-nfc` directly
2. Send bootloader commands manually (GET_INFO → ENTER_UPDATE → data → FINALIZE)
3. Bypass HAL entirely

Note: The legitimate hash/sig must still be sent (bootloader expects them in sequence) but the OVERFLOW exploit proves the bootloader doesn't truly validate them — it just processes the data and continues.

## Samsung SEN4 Protocol State Machine

From `nfc_nci_sec.so` reverse engineering:

```
SEN4_OPEN
  → NCI_CORE_RESET → NCI_CORE_RESET_RSP
  → NCI_CORE_INIT → NCI_CORE_INIT_RSP
  → NCI_PROP_FW_CFG → NCI_PROP_FW_CFG_RSP
  → SEN4_FIRMWARE_DOWNLOAD
    → ENTER_UPDATE_MODE
    → HASH check (HAL-side SHA1/SHA256)
    → Signature check (HAL-side RSA-1024)
    → Send sectors (nfc_fw_send_data)
    → FW_COMPLETE_RSP
  → Reboot
```

### Samsung Firmware Files
- `NFC_FW.bin` (151852 bytes) — Raw firmware with NCI header
- `sec_s3nrn82_firmware.bin` (151852 bytes) — Signed package with 2× RSA-1024 signatures
- `sec_s3nrn82_rfreg.bin` (3056 bytes) — RF register configuration

### sec_s3nrn82_firmware.bin Structure
```
+0x00: "201901280532"      ; Build date (ASCII)
+0x0C: FFFFFFFF            ; Separator
+0x10: 0x020A0045          ; Type/version
+0x14: 0x2C                ; Offset to signature 1
+0x18: 0x80                ; Signature 1 size (128 bytes = RSA-1024)
+0x1C: 0x12C               ; Offset to firmware payload
+0x20: 0x25                ; Number of flash chunks (37 sectors)
+0x24: 0xAC                ; Offset to signature 2
+0x28: 0x80                ; Signature 2 size (128 bytes)
+0x2C-0xAB: Signature 1    ; RSA-1024 (128 bytes)
+0xAC-0x12B: Signature 2   ; RSA-1024 (128 bytes)
+0x12C-end: Firmware payload
```

## Existing Custom Firmware Examples

### s3nrn82_custom_firmware_release/
Complete MIFARE Classic tag emulation firmware:
- Full NFC-A Type 2/4 tag state machine
- MIFARE authentication (Crypto1)
- Configurable ATQA, SAK, UID
- Block read/write emulation

### s3nrn82_exploit/irqDiagCode
Self-cleaning execution verification firmware:
1. Zeros I2C controller registers (proves execution)
2. Delay loop (~2s at 24MHz)
3. Erases own magic word → returns to bootloader mode
4. Safe: last instruction from flash is BX to ROM

### s3nrn82_exploit/nciResponderCode
NCI protocol responder firmware:
- Initializes I2C slave controller
- Handles CORE_RESET_CMD with proper NCI response
- Inline hw_init_clocks (bypasses fatal bit 0 check)
- Uses ROM functions for I2C communication

---

*Last updated: 2026-12-10*
*Research conducted on own hardware (Samsung Galaxy A10 SM-A105FN)*
