# Release Notes

## v1.0.0 — S3NRN82 Research Edition (2026-12-09)

First complete release of NFCDumper with the Samsung S3NRN82 NFC controller
research toolkit.

### Android App
- **Tag Reader**: read and dump MIFARE Classic 1K/4K tags with nested
  authentication attack (mfoc-style key recovery)
- **MIFARE Emulator**: Crypto-1 card emulation via NCI listen mode
- **ROM Dump**: extract the S3NRN82 bootloader ROM (8192 bytes) via
  side-channel I2C buffer overflow exploit (requires root + Magisk)
- **Hex Viewer**: color-coded ROM viewer with region highlighting
  (vectors in blue, code in green, padding in gray, addresses in magenta)
- **Firmware Analysis**: Cortex-M0 interrupt vector table decoder,
  function identifier (hw_init, boot_decision, IRQ handlers, NCI/crypto,
  i2c_init, flash_write, flash_erase_page, init_all), and CPSID I patcher

### Exploit Binary
- Native arm64 Go binary (`exploit_writer`) with commands:
  - `dump` — full 8 KB bootloader ROM extraction via 1-byte probes at 25ms intervals
  - `fixdump` — targeted re-read of mismatched addresses (up to 3 retries per address)
  - Buffer overflow at shellcode RAM address `0x20002D74`, LR spray with `0x20002D75` (Thumb)
  - Transition-based I2C decoder with MSB (bit 7) error correction

### Research Findings
- Complete S3NRN82 bootloader ROM map:
  - 48 Cortex-M0 interrupt vectors at `0x0000`-`0x00BF`
  - 7560 bytes of Thumb code at `0x00C0`-`0x1D87`
  - Initial SP `0x20003000`, Reset vector `0x000002F5`
  - 11 identified functions including hw_init, boot_decision, NCI/crypto block
- Crypto-1 LFSR implementation validated against Proxmark3 (9/9 KAT pass)
- HIDL NCI relay for direct vendor HAL control from root

### Proxmark3 Support
- Verification script (`proxmark3_crypto1_validate.sh`) with commands:
  check, info, auth, nonces, keys, nested, autopwn, dump, compare, raw
- Compatible with Longa Ultimate PRO (Suzhou Longa, Iceman firmware)

### Known Limitations
- MIFARE Classic emulation is partial (HCE-F path only; Crypto-1 runs in
  the hardware controller, not accessible via Android HCE)
- Custom firmware flashing: writes to chip flash succeed but the internal
  bootloader integrity check rejects modified images
- ROM dump bit 7 (MSB) has higher error rate due to I2C transition ambiguity;
  multi-pass correction compensates

### Hardware Tested
- Samsung Galaxy A10 (SM-A105FN), Android 11, Magisk 30.7
- S3NRN82 NFC controller (ARM Cortex-M0, chip-id 0x82)
- Proxmark3 Longa Ultimate PRO v1 (Iceman RDV4 firmware)
