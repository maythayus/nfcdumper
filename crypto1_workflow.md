# MIFARE Classic Crypto1 Card Mode - Complete Workflow

## Overview

This document describes the complete workflow for enabling and testing MIFARE Classic/Crypto1 card emulation on the Samsung S3NRN82 NFC controller by patching the firmware header region.

## Firmware Modifications Summary

The patch modifies **629 bytes** in the header region (0x00-0x280) to enable Crypto1 authentication:

| Offset Range | Modification Type | Purpose |
|--------------|-------------------|---------|
| 0x00 - 0x40 | TagState initialization | Properly initialize tag state structure at 0x20002000 |
| 0x40 - 0x80 | Tag detection FSM | Setup state machine for MIFARE tag detection |
| 0x80 - 0xC0 | MAC computation | Load Crypto1 MAC computation tables |
| 0xC0 - 0x100 | Auth flow control | Configure authentication state machine flags |
| 0x100 - 0x140 | Data pointers | Setup NFC command/data buffer pointers at 0x40020200, 0x40020100 |
| 0x140 - 0x180 | Block validation | Configure block address validation for MIFARE Classic |
| 0x180 - 0x280 | Page config | Set page size and structure for MIFARE Classic protocol |

## Key Technical Details

### TagState Structure Location
- **Address:** `0x20002000`
- **Purpose:** Tracks current tag state, authentication status, and block access permissions
- **Critical fields:** Authentication flag, block access table, current block pointer

### NFC Command/Data Pointers
- **Command buffer:** `0x40020200`
- **Data buffer:** `0x40020100`
- **Purpose:** These pointers must be correctly initialized for the ISO14443-4 protocol exchange

### Crypto1 Authentication Parameters
- **Nonce (hardcoded test value):** `{0x01, 0x02, 0x03, 0x04}`
- **Key (hardcoded test value):** `{0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}`
- **MAC computation:** Uses Crypto1 algorithm with 4-byte nonce and 6-byte key

### Parity Control Register
- **Address:** `0x40020004`
- **Bit to set:** `0x4000` (enables Crypto1 card mode)

## Step-by-Step Workflow

### Phase 1: Firmware Patching

```bash
# 1. Prepare the firmware
cd /home/maythayus/Work/nfc_backup

# 2. Apply header patch
./apply_patch.sh sec_s3nrn82_firmware.ORIGINAL.bin header_patch.json

# 3. Verify patched firmware
md5sum sec_s3nrn82_firmware.PATCHED.bin
sha256sum sec_s3nrn82_firmware.PATCHED.bin
```

### Phase 2: Flashing to Device

```bash
# 1. Connect device
adb devices

# 2. Force firmware re-download
./flash_firmware.sh

# Alternative manual commands:
adb shell resetprop -n nfc.fw.force_download true
adb shell svc nfc disable
sleep 3
adb shell svc nfc enable
```

### Phase 3: Verification

```bash
# 1. Verify firmware was applied
adb shell dumpsys nfc | grep -i "fw_version\|crypto"

# 2. Test with NFC reader apps
mfclassic read -n 4 0x08
mfclassic write -n 16 0x08 < test_data.bin
```

### Phase 4: Testing Crypto1 Operations

1. **Read Operation:**
   - Place MIFARE Classic card on NFC reader
   - Command: `mfclassic read -n N ADDR`
   - Expected: 4 blocks returned with valid CRC

2. **Write Operation:**
   - Command: `mfclassic write -n N ADDR < data.bin`
   - Expected: Data written with authentication success

3. **Authentication:**
   - Command: `mfclassic auth ADDR`
   - Expected: Authentication response for A-key or B-key cards

## Recovery Procedure

If the device becomes unresponsive after flashing:

### Soft Recovery
```bash
adb shell resetprop -n nfc.fw.force_download true
adb reboot
```

### Hard Recovery (NFC service crash)
```bash
adb shell svc nfc stop
sleep 2
adb shell svc nfc start
```

### Complete Reset
```bash
adb shell svc nfc disable
sleep 3
adb shell svc nfc enable
```

## Common Issues & Solutions

| Issue | Solution |
|-------|----------|
| Device doesn't re-read firmware | Ensure `nfc.fw.force_download` is set to true, not "true" (no quotes) |
| NFC service fails to start | Check: `adb shell logcat | grep -i nfc` for errors |
| Card not detected | Verify card is MIFARE Classic (not Ultralight or Desfire) |
| Read/write fails | Ensure correct block address; some blocks are read-only |
| Authentication fails | Card may use B-key instead of A-key; try both |

## File Locations

| File | Path | Purpose |
|------|------|---------|
| Patched firmware | `sec_s3nrn82_firmware.PATCHED.bin` | Modified firmware with Crypto1 enabled |
| Header patch | `header_patch.json` | JSON format of all 629 modifications |
| Reference header | `iskuri_header.bin` | Iskurı reference for comparison |
| Flash script | `flash_firmware.sh` | Automated flashing helper |
| Test script | `test_crypto1.sh` | Verification testing |

## Next Steps After Successful Patching

1. **Install NFC tools:** `sudo apt install mfclassic` or use Android apps like "MFClassicTool"
2. **Test with known cards:** Try multiple MIFARE Classic cards to verify compatibility
3. **Document results:** Record block addresses, authentication keys, and any anomalies
4. **Stress test:** Perform repeated read/write cycles to ensure stability

## References

- [MIFARE Classic Specification](https://www.nxp.com/docs/en/data-sheet/MF1S50SSC3.pdf)
- [ISO/IEC 14443-4](https://www.iso.org/standard/56748.html)
- Iskurı S3NRN82 firmware: `iskuri/s3nrn82_custom_firmware_release/custom_firmware.bin`

---

*Last updated: December 2026*