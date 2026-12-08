# NFCDumper

An Android MIFARE Classic reader/emulator plus a research toolkit for the
Samsung A10 NFC stack (S3NRN82 controller, S.LSI 4.5.10 firmware).

This repository has two tracks:

1. **App (`android/`)** — a self-contained APK that reads and dumps
   MIFARE Classic / Ultralight tags, with a `mfoc`-style nested
   authentication attack and direct unlocked-block reads.
2. **Research (`firmware/`, `magisk_module/`, `tools/`)** — a reverse
   engineering set for the Samsung S3NRN82 NFC controller: a
   Cortex-M0 bare-metal MIFARE emulator (C + startup), a Crypto-1
   reference implementation validated against Proxmark3 crapto1, a
   HIDL NCI relay that drives the vendor HAL from root, and a
   Magisk module that overlays a custom
   `/vendor/firmware/nfc/NFC_FW.bin`.

## Current status

| Component | Status |
|-----------|--------|
| Android app, read + dump MIFARE Classic 1K/4K | ✅ works |
| Nested A→B authentication (mfoc-style) | ✅ works |
| Crypto-1 LFSR implementation (C + Python ref) | ✅ 9/9 known-answer tests pass |
| HIDL NCI relay via `app_process` under root | ✅ works |
| MIFARE Classic emulation via Android NCI listen | ⚠️ partial, HCE-F path only |
| Flashing custom firmware onto the S3NRN82 chip | ❌ written to flash, chip integrity check rejects it and the stock image is restored at next boot |

The firmware track is research-grade. It writes successfully to the chip's
flash (sectors 0–35, 151 KB), but the chip's internal bootloader verifies
the image before executing it and falls back to the stock copy when the
check fails. No chip damage or boot regression has been observed.

## Hardware

- Samsung Galaxy A10 (SM-A105FN), Android 11
- NFC controller: Samsung S.LSI **S3NRN82** (ARM Cortex-M0, Thumb-only)
- Root via Magisk 30.7
- Proxmark3 Ultimate Iceman (COM port, tuning ≈51 V at 13.56 MHz)

## Building the Android app

```powershell
cd android
./gradlew.bat assembleDebug
```

APK: `android/app/build/outputs/apk/debug/app-debug.apk`.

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

## Proxmark3 verification

The PM3 Ultimate on COM9 is used to re-tune the antenna and sniff the
emulator:

```powershell
pm3 -p COM9 -c "hw tune"
pm3 -p COM9 -c "hf 14a reader"
pm3 -p COM9 -c "hf mf sim --uid DEADBEEF"
```

## Repository layout

```
nfc_backup/
├── android/                      # Android app (reader/dumper, HIDL relay, emulator UI)
│   └── app/src/main/java/com/nfcdumper/
├── firmware/                     # S3NRN82 custom firmware (C + startup + linker)
│   ├── main.c  mifare.c  crypto1.c  startup.s  linker.ld  Makefile
│   ├── card_data.h               # gitignored — real badge dump
│   └── test_crypto1.py           # Crypto-1 known-answer tests
├── magisk_module/                # Magisk systemless overlay
│   └── s3nrn82-fw-emulator/
├── tools/                        # Analysis & relay tools (dumper APIs, hidl_nci)
└── docs/                         # Procedure notes
```

## What is NOT in this repository (by policy)

- Real badge dumps, UIDs, or Crypto-1 keys
- Samsung vendor HAL binaries pulled from the device
- Stock `sec_s3nrn82_firmware.bin` and iskuri header bytes
- Proxmark3 traces or logs containing card data

See `.gitignore` for the full list.

## License

MIT (code written in this repo). Samsung proprietary firmware and
Ghidra distributions are **not** covered by this license and are
deliberately excluded from version control.

## Author

Research by the repository owner on their own hardware. Contributions
welcome via pull requests against the `master` branch.
