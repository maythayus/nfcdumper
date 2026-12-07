# NFC Badge Dumper - MIFARE Classic Emulation

A reverse-engineered Android application that emulates MIFARE Classic (Crypto1) card behavior by injecting a state machine into the S3NRN82 NFC controller firmware on Samsung Galaxy A10.

## Features

- **MIFARE Classic 1K/4K emulation** via Crypto1 state machine injection
- **Universal compatibility** - Works on all Android versions (API 21+) including Samsung devices
- **No root required** - Uses standard Android NFC APIs
- **Badge dumping** - Read and extract data from MIFARE Classic tags
- **Multi-protocol support** - Also supports MIFARE Ultralight

## Requirements

### Firmware Modifications
The S3NRN82 firmware must be patched to include the Crypto1 state machine bytecode at offset `0xac`. The patch adds a 70-byte payload that handles MIFARE Classic protocol operations.

### Android App
- Minimum SDK: API 21 (Android 5.0)
- Target SDK: API 34
- NFC permission (declared in manifest)

## State Machine Injection Point

| Offset | Description | Action |
|--------|-------------|--------|
| 0x12 | Version bump - crash point if modified | Bump to increment version |
| 0xac | Payload injection | Inject Crypto1 state machine bytecode |

### RF Register Control

The parity control register at `0x40020004 |= 0x4000` enables Crypto1 card mode. This is accessed via the HAL layer after firmware injection.

## State Machine Operations

The injected bytecode handles 11 MIFARE Classic operations:

1. **Initialize Crypto1 context** - Set up authentication keys and block pointers
2. **Set block size** - Configure 16-byte block handling
3. **Enable legacy mode** - Allow backward compatibility
4. **Configure RF driver FIFO** - Setup octet-based framing with parity control
5. **Set parity control** - Enable Crypto1 parity checking
6. **AUTHENTICATE_REQUEST** - Handle key authentication
7. **READ_DATA** - Return block data to reader
8. **READ_BLOCK** - Sequential block reading
9. **READ_SECTOR** - Sector-level access
10. **HALT_REQUEST** - Proper tag halting
11. **STOP_REQUEST** - Clean shutdown

## Building the Android App

```bash
cd android
./gradlew assembleDebug
```

The APK will be at `android/app/build/outputs/apk/debug/app-debug.apk`

## Usage

1. Install the app on a Galaxy A10 (or compatible device with patched firmware)
2. Tap "Start Scanning" button
3. Hold the MIFARE Classic badge near the NFC antenna
4. View UID, type, and all readable data blocks

## Supported Tags

- MIFARE Classic 1K (UID prefix 0x2F)
- MIFARE Classic 4K (UID prefix 0x3F)
- MIFARE Ultralight (UID prefix 0x04, 0x05, 0x08)
- MIFARE Ultralight C (UID prefix 0x14, 0x15)

## Project Structure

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
├── README.md
├── sec_s3nrn82_firmware.ORIGINAL.bin
├── sec_s3nrn82_firmware.PATCHED.bin
```

## License

MIT License - Feel free to use this for research, education, or commercial purposes.

## Author

Maythayus - Reverse Engineering Research
