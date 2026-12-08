# NFCDumper

A comprehensive NFC reader and emulator for Android, built on the Proxmark3 framework.

## 🌟 Key Features

### Core Functionality
- **Full NFC card reading and dumper** - Read all data blocks from MIFARE Classic and other tags
- **NFC tag emulation** - Emulate MIFARE Classic 1K/4K cards on compatible devices  
- **Crypto-1 encrypted card decryption** - Decrypt sector data with complete support for MIFARE Classic protocol
- **Multi-protocol support** - Handles MIFARE Classic, Ultralight, and other common card types

### Easy to Use
- **No Root Required** - Runs entirely on the device without requiring root access
- **Lightweight and fast** - Optimized for quick operation
- **Cross-platform ready** - Works on all Android versions with NFC hardware support

## 📋 Requirements

### Hardware
- Android device with NFC hardware support
- Android 5.0 (Lollipop) or higher

### Software
- Minimum SDK: API 21 (Android 5.0)
- Target SDK: API 34

### Permissions
- NFC permission (declared in manifest)

## 🛠️ Building the Android App

```bash
cd android
./gradlew assembleDebug
```

The APK will be at `android/app/build/outputs/apk/debug/app-debug.apk`

## 📱 Usage

1. Install the app on your Android device
2. Tap "Start Scanning" button  
3. Hold the NFC card near the NFC antenna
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
├── app-debug.apk          # Build artifact
└── [scripts & analysis files]
```

## 🔐 Key Attacks & Features Implemented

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
