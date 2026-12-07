# NFCDumper - MIFARE Classic Emulator & Badge Dumper

A reverse-engineered Android application that emulates MIFARE Classic (Crypto-1) card behavior by injecting a custom state machine into the S3NRN82 NFC controller firmware on Samsung Galaxy devices.

## 🌟 Features

### Core Functionality
- **MIFARE Classic 1K/4K emulation** via Crypto-1 state machine injection
- **Universal compatibility** - Works on all Android versions (API 21+) including Samsung devices
- **No root required** - Uses standard Android NFC APIs
- **Badge dumping** - Read and extract data from MIFARE Classic tags
- **Multi-protocol support** - Also supports MIFARE Ultralight

### Advanced Attacks
- **Direct block reading** (`r a u` / `r b u`) - Reveal keys without prior authentication
- **Nested A→B authentication** - Complete mfoc-style attack implementation
- **Phase 1+2+3 per sector** - Full MCT-style sector-by-sector attacks
- **Auto-save dumps** - Automatic dump storage even without common keys

## 📋 Requirements

### Firmware Modifications
The S3NRN82 firmware must be patched to include the Crypto-1 state machine bytecode at offset `0xac`. The patch adds a 70-byte payload that handles MIFARE Classic protocol operations.

### Android App
- **Minimum SDK:** API 21 (Android 5.0)
- **Target SDK:** API 34
- **Permissions:** NFC permission (declared in manifest)

## 🔧 State Machine Injection Point

| Offset | Description | Action |
|--------|-------------|--------|
| `0x12` | Version bump - crash point if modified | Bump to increment version |
| `0xac` | Payload injection | Inject Crypto-1 state machine bytecode |

### RF Register Control

The parity control register at `0x40020004 \|= 0x4000` enables Crypto-1 card mode. This is accessed via the HAL layer after firmware injection.

## 🎯 State Machine Operations

The injected bytecode handles 11 MIFARE Classic operations:

1. **Initialize Crypto-1 context** - Set up authentication keys and block pointers
2. **Set block size** - Configure 16-byte block handling
3. **Enable legacy mode** - Allow backward compatibility
4. **Configure RF driver FIFO** - Setup octet-based framing with parity control
5. **Set parity control** - Enable Crypto-1 parity checking
6. **AUTHENTICATE_REQUEST** - Handle key authentication
7. **READ_DATA** - Return block data to reader
8. **READ_BLOCK** - Sequential block reading
9. **READ_SECTOR** - Sector-level access
10. **HALT_REQUEST** - Proper tag halting
11. **STOP_REQUEST** - Clean shutdown

## 🛠️ Building the Android App

```bash
cd android
./gradlew assembleDebug
```

The APK will be at `android/app/build/outputs/apk/debug/app-debug.apk`

## 📱 Usage

1. Install the app on a Galaxy A10 (or compatible device with patched firmware)
2. Tap "Start Scanning" button
3. Hold the MIFARE Classic badge near the NFC antenna
4. View UID, type, and all readable data blocks

## 🏷️ Supported Tags

- **MIFARE Classic 1K** (UID prefix `0x2F`)
- **MIFARE Classic 4K** (UID prefix `0x3F`)
- **MIFARE Ultralight** (UID prefix `0x04`, `0x05`, `0x08`)
- **MIFARE Ultralight C** (UID prefix `0x14`, `0x15`)

## 📁 Project Structure

```
nfc_backup/
├── android/
│   ├── app/
│   │   ├── build.gradle
│   │   └── src/main/
│   │       ├── AndroidManifest.xml
│   │       ├── java/com/nfcdumper/
│   │       │   ├── MainActivity.java
│   │       │   └── NfcReader.java
│   │       └── res/
│   │           ├── layout/activity_main.xml
│   │           └── values/strings.xml
├── nfc_flash_toolkit.sh
├── PROCEDURE_FLASH_S3NRN82.md
├── README.md
├── REVERSE_NOTES.md
├── sec_s3nrn82_firmware.ORIGINAL.bin
└── sec_s3nrn82_firmware.PATCHED.bin
```

## 📊 Dumps Storage

All dumps are automatically saved to `/storage/emulated/0/NFCDumper/dumps/` with format `tagid_timestamp.dump`. Files can be reused later with `mfc.loadTagData()` for complete emulation.

## 🔐 Key Attacks Implemented

### Direct Block Reading (Unlocked Syntax)
- **`r a u`** - Read block A without authentication
- **`r b u`** - Read block B without authentication
- Reveals keys without requiring prior authentication steps

### Nested Authentication (mfoc-style)
- Complete **A→B nested authentication** attack
- Phase 1+2+3 implementation per sector
- Auto-detection of common keys with fallback to direct reading

### MCT-style Sector Attacks
- **Phase 1+2+3** for each sector
- Comprehensive coverage of all 16 sectors on Crypto-1 tags

## 📄 License

MIT License - Feel free to use this for research, education, or commercial purposes.

## 👤 Author

Maythayus - Reverse Engineering Research
