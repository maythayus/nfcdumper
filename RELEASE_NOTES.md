# Release Notes - NFCDumper

## Latest Version (v1.0)

### 🎉 Major Features
- **Complete MIFARE Classic Crypto-1 Emulation** via S3NRN82 firmware injection
- **Nested A→B authentication attack** (mfoc-style) with full Phase 1+2+3 implementation per sector
- **Direct block reading** (`r a u` / `r b u`) - unlocked syntax reveals keys without prior authentication
- **Auto-save dumps** even when common keys are not found
- **Multi-protocol support** including MIFARE Ultralight

### 🔧 Technical Improvements
- Fixed compilation bugs (`SimpleDateFormat`, `usedKey` scope, `TimeZone` import)
- Improved dump storage with dedicated file path `/storage/emulated/0/NFCDumper/dumps/`
- Enhanced sector-by-sector attack coverage (16 sectors complete)
- Optimized nested authentication detection logic

### 📦 Deliverables
- Compiled APK: `app-debug.apk` ready for deployment
- Patched firmware: S3NRN82 with Crypto-1 state machine at offset 0xac
- Complete reverse engineering documentation

### 🎯 Badge Compatibility
- MIFARE Classic 1K (UID prefix 0x2F)
- MIFARE Classic 4K (UID prefix 0x3F)
- MIFARE Ultralight (UID prefix 0x04, 0x05, 0x08)
- MIFARE Ultralight C (UID prefix 0x14, 0x15)

### 🛠️ Requirements
- Samsung Galaxy A10 or compatible device with patched S3NRN82 firmware
- Android API 21+ (no root required)
- NFC permission granted

---
*Built for research, education, and commercial badge backup applications.*
