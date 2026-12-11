# NFCDumper

An Android MIFARE Classic reader/emulator and NFC controller research toolkit
for the Samsung Galaxy A10 (S3NRN82 controller, S.LSI 4.5.10 firmware).

## Features

### Android App (`android/`)
- **Tag Reader** — read and dump MIFARE Classic 1K/4K and Ultralight tags
- **Nested Attack** — `mfoc`-style nested authentication to recover unknown keys
- **NCI Card Emulator** — hardware-level NFC card emulation via HIDL relay to the S3NRN82 controller, bypassing Android's HCE limitations
- **ISO-DEP APDU Handler** — responds to reader commands (SELECT AID, GET DATA) while emulating
- **ROM Dump** — extract the S3NRN82 bootloader ROM (8 KB) via side-channel I2C probing (requires root)
- **Hex Viewer** — color-coded ROM viewer with region highlighting (vectors, code, padding)
- **Firmware Analysis** — interrupt vector table decoder, function identifier, and CPSID I patcher

### Exploit Toolkit (`Samsung-NFC-Controller-Reverse-Engineering/`)
- **exploit_writer** (Go, ARM64) — S3NRN82 firmware exploit using buffer overflow at `0x20002D74`
  - `mifare` — flash custom firmware (replaces NCI stack)
  - `patchsak` — single-byte flash patch to change SAK from 0x20 to 0x08 (preserves stock firmware)
  - `recover` — restore stock firmware from bootloader
  - `romdump` / `fixdump` — extract and verify bootloader ROM
  - `hold` — keep chip in firmware mode for analysis
- **HIDL NCI Relay** (`tools/hidl_nci/`) — drives the Samsung NFC HAL from root via `app_process`, enabling raw NCI command injection

### Research Findings

#### S3NRN82 SAK Register
The SAK (Select Acknowledge) byte that identifies the card type to readers is **hardcoded in the CLIF SIGPRO_CM_CONFIG register** at flash address `0xA678`:
- Instruction: `MOVS R5, #0x20` at firmware offset `0x8678`
- Register: `0x50021080` (CLIF SIGPRO_CM_CONFIG)
- Cannot be changed via NCI SET_CONFIG, rfreg.bin, or vendor commands
- Only modifiable via direct flash patching (the `patchsak` exploit command)

#### CORE_RESET Behavior
Sending NCI `CORE_RESET` after the HIDL relay handshake **destroys the CLIF listen configuration** set during POST_INIT. The emulator must skip CORE_RESET to preserve the RF field configuration.

#### Reader Protocol Switching
Access control readers switch protocols based on SAK:
| SAK | Protocol | Authentication |
|-----|----------|----------------|
| 0x08 | MIFARE Classic | Shared key (AUTH_A/AUTH_B) |
| 0x20 | ISO-DEP | PKI certificates (PIV/Calypso) |

This is critical: the same physical reader uses completely different security models depending on the SAK byte it receives during anti-collision.

## Current Status

| Component | Status |
|-----------|--------|
| Android app — read + dump MIFARE Classic 1K/4K | Working |
| Nested authentication attack (mfoc-style) | Working |
| Crypto-1 LFSR (C + Python reference) | Working — 9/9 KAT pass |
| HIDL NCI relay via `app_process` (root) | Working |
| ROM dump via side-channel exploit | Working — 8192/8192 bytes |
| Hex viewer + firmware analysis UI | Working |
| NCI card emulation (custom UID) | Working — UID accepted by access control reader |
| ISO-DEP APDU responder | Working — responds to SELECT AID, GET DATA, PIV queries |
| SAK flash patch (0x20 → 0x08) | Built — shellcode ready, not yet tested |
| MIFARE Classic auth emulation | Pending — requires SAK=0x08 patch first |

## Hardware

- Samsung Galaxy A10 (SM-A105FN), Android 11
- NFC controller: Samsung S.LSI **S3NRN82** (ARM Cortex-M0, Thumb-only, chip-id `0x82`)
- Root via Magisk 30.7
- ACR122U USB reader (PN532-based) for verification

## Building

### Android App

Requirements: JDK 17, Android SDK.

```bash
cd android
./gradlew assembleDebug
adb install -r app/build/outputs/apk/debug/app-debug.apk
```

### Exploit Writer

Requirements: Go 1.21+, cross-compilation for ARM64.

```bash
cd Samsung-NFC-Controller-Reverse-Engineering/s3nrn82_exploit
GOOS=linux GOARCH=arm64 go build -o exploit_writer exploit_writer.go
adb push exploit_writer /data/local/tmp/exploit_writer
adb shell "su -c 'chmod 755 /data/local/tmp/exploit_writer'"
```

### HIDL NCI Relay

```bash
cd tools/hidl_nci
javac -source 8 -target 8 HidlNciRelay.java
dx --dex --output=hidl_nci.dex HidlNciRelay.class
adb push hidl_nci.dex /data/local/tmp/
```

## Usage

### Card Emulation

```bash
# Launch emulator from ADB
adb shell "am start -n com.nfcdumper/.EmulatorActivity --ez autostart true"
```

The emulator:
1. Disables Android NFC service
2. Connects to the S3NRN82 HAL via HIDL relay (no CORE_RESET)
3. Configures listen mode with custom UID via NCI SET_CONFIG
4. Responds to reader APDU commands in a data loop

### SAK Flash Patch

```bash
# Disable NFC and kill HAL first
adb shell "su -c 'svc nfc disable'"
sleep 3
adb shell "su -c 'pkill -9 sec.android.hardware.nfc'"
sleep 2

# Patch SAK byte in firmware flash (0x20 → 0x08)
adb shell "su -c '/data/local/tmp/exploit_writer patchsak'"

# To restore stock firmware
adb shell "su -c '/data/local/tmp/exploit_writer recover'"
# Or simply reboot — HAL re-flashes stock from /vendor
```

### ROM Dump

```bash
adb shell "su -c '/data/local/tmp/exploit_writer romdump'"
adb shell "su -c '/data/local/tmp/exploit_writer fixdump'"
```

## S3NRN82 Bootloader ROM

The app includes a verified dump of the S3NRN82 bootloader ROM (8192 bytes, address range `0x0000`–`0x1FFF`):

| Region | Address | Size | Content |
|--------|---------|------|---------|
| Vectors | `0x0000`–`0x00BF` | 192 B | 48 Cortex-M0 interrupt vectors |
| Code | `0x00C0`–`0x1D87` | 7560 B | Thumb instructions |
| Padding | `0x1D88`–`0x1FFF` | 632 B | `0xFF` fill |

Key ROM functions:
| Function | Address | Purpose |
|----------|---------|---------|
| `flash_write` | `0x1009` | Write words to flash (dest, src, count) |
| `flash_erase_page` | `0x1035` | Erase 512-byte flash page |
| `boot_decision` | `0x0153` | Firmware boot entry point |

## Repository Layout

```
nfc_backup/
├── android/                        # Android app
│   └── app/src/main/
│       ├── java/com/nfcdumper/
│       │   ├── NciController.java         # NCI HAL controller + APDU handler
│       │   ├── EmulatorActivity.java      # Emulation UI + control
│       │   ├── MifareClassicDumper.java   # Tag reader / nested attack
│       │   ├── Crypto1.java               # LFSR cipher (Java)
│       │   ├── RomDumper.java             # Side-channel ROM extraction
│       │   ├── RomViewActivity.java       # Hex viewer
│       │   └── AnalysisActivity.java      # Firmware analysis
│       └── assets/
│           ├── exploit_writer_arm64       # Native exploit binary
│           └── a10_bootloader.bin         # Verified S3NRN82 bootloader ROM
├── Samsung-NFC-Controller-Reverse-Engineering/
│   └── s3nrn82_exploit/
│       └── exploit_writer.go              # Go exploit (flash, patchsak, recover, romdump)
├── firmware/                       # S3NRN82 custom firmware (C + startup + linker)
│   ├── main.c  mifare.c  crypto1.c  startup.s  linker.ld  Makefile
│   └── card_data.h                 # gitignored — real badge data
├── tools/hidl_nci/                 # HIDL NCI relay for raw HAL access
├── magisk_module/                  # Magisk systemless overlay
├── docs/                           # Research documentation
└── proxmark3_crypto1_validate.sh   # PM3 verification script
```

## What is NOT in This Repository (by policy)

- Real badge dumps, UIDs, or Crypto-1 keys
- Samsung vendor HAL binaries pulled from the device
- Stock `sec_s3nrn82_firmware.bin` and header bytes
- Proxmark3 traces or logs containing card data
- Local synthesis documents with sensitive research data

See `.gitignore` for the full list.

## License

MIT (code written in this repo). Samsung proprietary firmware and
third-party tools are **not** covered by this license and are
deliberately excluded from version control.

## Author

Research by the repository owner on their own hardware. Contributions
welcome via pull requests against the `master` branch.
