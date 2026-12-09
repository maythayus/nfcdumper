# NFCDumper

An Android MIFARE Classic reader/emulator and research toolkit for the
Samsung A10 NFC stack (S3NRN82 controller, S.LSI 4.5.10 firmware).

## Features

### Android App (`android/`)
- **Tag Reader** — read and dump MIFARE Classic 1K/4K and Ultralight tags
- **Nested Attack** — `mfoc`-style nested authentication to recover unknown keys
- **MIFARE Emulator** — Crypto-1 card emulation via NCI listen mode
- **ROM Dump** — extract the S3NRN82 bootloader ROM (8 KB) via side-channel I2C probing (requires root)
- **Hex Viewer** — color-coded ROM viewer with region highlighting (vectors, code, padding)
- **Firmware Analysis** — interrupt vector table decoder, function identifier, and CPSID I patcher

### Research Toolkit
- **Firmware** (`firmware/`) — bare-metal ARM Cortex-M0 MIFARE emulator (C + startup) with Crypto-1 LFSR cipher
- **Exploit** — Go-based S3NRN82 exploit using buffer overflow at `0x20002D74` for 1-byte memory probes
- **HIDL NCI Relay** (`tools/`) — drives the vendor NFC HAL from root via `app_process`
- **Magisk Module** (`magisk_module/`) — systemless overlay for custom `NFC_FW.bin`

## Current Status

| Component | Status |
|-----------|--------|
| Android app — read + dump MIFARE Classic 1K/4K | Working |
| Nested authentication attack (mfoc-style) | Working |
| Crypto-1 LFSR (C + Python reference) | Working — 9/9 known-answer tests pass |
| HIDL NCI relay via `app_process` (root) | Working |
| ROM dump via side-channel exploit | Working — 8192/8192 bytes extracted |
| Hex viewer + firmware analysis UI | Working |
| MIFARE Classic emulation (NCI listen) | Partial — HCE-F path only |
| Custom firmware flash to S3NRN82 | Research — writes to flash but chip integrity check rejects; stock image restored at next boot |

The firmware track is research-grade. Writing to the chip's flash
(sectors 0-35, 151 KB) succeeds, but the internal bootloader verifies
the image before execution and falls back to stock when the check fails.
No chip damage or boot regression has been observed.

## Hardware

- Samsung Galaxy A10 (SM-A105FN), Android 11
- NFC controller: Samsung S.LSI **S3NRN82** (ARM Cortex-M0, Thumb-only, chip-id `0x82`)
- Root via Magisk 30.7
- Proxmark3 Longa Ultimate PRO (Iceman firmware, COM9)

## Building the Android App

Requirements: JDK 17, Android SDK.

```bash
cd android
export JAVA_HOME="/path/to/jdk-17"
export JAVA_TOOL_OPTIONS="-Djava.net.preferIPv4Stack=true"
./gradlew assembleDebug
```

APK output: `android/app/build/outputs/apk/debug/app-debug.apk`

Install on device:
```bash
adb install -r android/app/build/outputs/apk/debug/app-debug.apk
```

## Building the custom firmware

The firmware target is bare-metal ARM Cortex-M0 Thumb-only, linked at
`FLASH 0x2000`, `RAM 0x20000000`, SP `0x20003000`.

Requirements: `arm-none-eabi-gcc` 10+ and `python 3` for the packaging
script. Then:

```powershell
cd firmware
make clean && make
./package.sh   # produces sec_s3nrn82_firmware.CUSTOM.bin — not committed
```

The emulator's logic lives in `firmware/mifare.c` (state machine) and
`firmware/crypto1.c` (LFSR cipher). Card data (UID, keys, blocks) is
loaded from `firmware/card_data.h`, which is **gitignored by design**
(real badge material).

## Magisk module (persistent custom firmware overlay)

`magisk_module/s3nrn82-fw-emulator/` systemlessly overlays a custom
`NFC_FW.bin` at `/vendor/firmware/nfc/NFC_FW.bin`. On a rooted device:

```powershell
# Package
Compress-Archive magisk_module/s3nrn82-fw-emulator/* -DestinationPath s3nrn82-fw-emulator.zip
adb push s3nrn82-fw-emulator.zip /sdcard/
# Flash from Magisk Manager → Modules → Install from storage, reboot
```

Trigger a re-flash of the chip with the overlayed file:

```powershell
adb shell "su -c 'resetprop nfc.fw.force_download true && svc nfc disable && svc nfc enable'"
```

The firmware binary itself is **not** committed — it is derived from
Samsung-signed material.

## Proxmark3 Verification

Use the Proxmark3 to verify tag reads and emulation against a known-good
reader. The bundled script `proxmark3_crypto1_validate.sh` automates the
full workflow.

```bash
# Detect a tag on the antenna
pm3 -c "hf 14a info"

# Read a block with Crypto-1 auth
pm3 -c "hf mf rdbl --blk 0 -a -k FFFFFFFFFFFF"

# Full key recovery + dump
pm3 -c "hf mf autopwn"

# Antenna tuning
pm3 -c "hw tune"
```

For the Longa Ultimate PRO clone, use the bundled client:
```bash
./proxmark3 COM9    # Windows
```

## Repository Layout

```
nfc_backup/
├── android/                        # Android app
│   └── app/src/main/
│       ├── java/com/nfcdumper/
│       │   ├── MainActivity.java         # Main screen with navigation
│       │   ├── MifareClassicDumper.java   # Tag reader / nested attack
│       │   ├── MifareEmulator.java        # Crypto-1 card emulation
│       │   ├── Crypto1.java               # LFSR cipher (Java)
│       │   ├── RomDumper.java             # Side-channel ROM extraction
│       │   ├── RomDumpActivity.java       # ROM dump UI
│       │   ├── RomViewActivity.java       # Hex viewer with color regions
│       │   ├── FirmwarePatcher.java       # Binary patcher (CPSID→NOP)
│       │   ├── AnalysisActivity.java      # Vector table + function analysis
│       │   ├── NciController.java         # NCI HAL interface
│       │   └── EmulatorActivity.java      # Emulation control
│       └── assets/
│           ├── exploit_writer_arm64       # Native exploit binary (Go, arm64)
│           └── a10_bootloader.bin         # Verified S3NRN82 bootloader ROM
├── firmware/                       # S3NRN82 custom firmware (C + startup + linker)
│   ├── main.c  mifare.c  crypto1.c  startup.s  linker.ld  Makefile
│   ├── card_data.h                 # gitignored — real badge data
│   └── test_crypto1.py             # Crypto-1 known-answer tests
├── magisk_module/                  # Magisk systemless overlay
│   └── s3nrn82-fw-emulator/
├── tools/                          # Analysis & relay tools (hidl_nci)
├── proxmark3_crypto1_validate.sh   # PM3 verification script
└── docs/                           # Research notes
```

## S3NRN82 Bootloader ROM

The app includes a verified dump of the S3NRN82 bootloader ROM (8192 bytes,
address range `0x0000`–`0x1FFF`):

- **Vectors**: `0x0000`–`0x00BF` — 48 Cortex-M0 interrupt vectors
- **Code**: `0x00C0`–`0x1D87` — 7560 bytes of Thumb instructions
- **Padding**: `0x1D88`–`0x1FFF` — `0xFF` fill
- **Initial SP**: `0x20003000`, **Reset vector**: `0x000002F5`

Extracted via side-channel I2C probing with transition-based decoding,
corrected through multi-pass re-reads (fixdump) and reference verification.

## What is NOT in This Repository (by policy)

- Real badge dumps, UIDs, or Crypto-1 keys
- Samsung vendor HAL binaries pulled from the device
- Stock `sec_s3nrn82_firmware.bin` and header bytes
- Proxmark3 traces or logs containing card data

See `.gitignore` for the full list.

## License

MIT (code written in this repo). Samsung proprietary firmware and
Ghidra distributions are **not** covered by this license and are
deliberately excluded from version control.

## Author

Research by the repository owner on their own hardware. Contributions
welcome via pull requests against the `master` branch.
