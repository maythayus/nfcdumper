# Release Notes — v1.1.0

**Date**: December 2026
**Branch**: `research-local`

## Highlights

### NCI Card Emulation (Working)
The Android app can now emulate NFC cards at the hardware level, bypassing Android's HCE limitations. The emulator drives the S3NRN82 NFC controller directly via HIDL relay, allowing custom UID emission that is accepted by access control readers.

### SAK Flash Patch (New)
A new `patchsak` command in `exploit_writer` can modify a single byte in the S3NRN82 firmware flash to change the SAK (Select Acknowledge) from `0x20` (ISO-DEP) to `0x08` (MIFARE Classic 1K). This is a non-destructive patch that preserves the entire stock firmware except for one instruction.

### ISO-DEP APDU Responder (New)
The emulator now handles ISO-DEP data exchange, responding to reader APDU commands including SELECT AID, GET DATA, and PIV queries. This enables interaction with access control readers that use ISO 7816 protocols.

## New Features

- **`exploit_writer patchsak`** — ARM Cortex-M0 shellcode that:
  - Copies flash page `0xA600` (512 bytes) to RAM
  - Erases the page
  - Modifies the SAK byte at offset `0x78` (`0x20` → `0x08`)
  - Writes the modified page back
  - Reboots the firmware via `boot_decision`

- **NciController APDU handler** — Processes reader commands in real-time:
  - SELECT AID (Calypso, DESFire, VIGIK proprietary)
  - GET DATA (CPLC, PIV objects: CHUID, CCC)
  - FCI (File Control Information) responses

- **HIDL NCI Relay improvements** — Skip CORE_RESET to preserve CLIF configuration after POST_INIT

## Research Discoveries

### SAK Register Location
- **Flash address**: `0xA678` (firmware base `0x2000` + offset `0x8678`)
- **Instruction**: `MOVS R5, #0x20` → `STR R5, [R2, #0]` where R2 = `0x50021080`
- **Register**: CLIF `SIGPRO_CM_CONFIG` at `0x50021080`
- Cannot be changed via software (NCI, rfreg.bin, vendor commands) — only via flash patch

### CORE_RESET Kills CLIF Config
Sending NCI CORE_RESET after relay handshake wipes the POST_INIT CLIF register configuration. The emulator must NOT send CORE_RESET to preserve RF field settings.

### Reader Protocol Switching
Access control readers use the SAK byte to decide which protocol to speak:
- SAK=0x08 → MIFARE Classic (shared key authentication)
- SAK=0x20 → ISO-DEP (PKI certificates, Calypso/PIV)

## Files Changed

### New
- `exploit_writer.go` — added `patchsak` command and `patchSAKShellcode`
- `NciController.java` — added `handleIsodepApdu()` for APDU response handling
- `RELEASE_NOTES_v1.1.0.md` — this file

### Modified
- `NciController.java` — NCI data loop, ISO-DEP activation, APDU routing
- `EmulatorActivity.java` — UI for emulator control
- `HidlNciRelay.java` — HIDL relay improvements
- `README.md` — updated with new features and research findings
- `.gitignore` — added SYNTHESE_COMPLETE.md exclusion

## Known Limitations

- SAK flash patch (`patchsak`) is built but **not yet tested** on the device
- MIFARE Classic authentication emulation requires SAK=0x08 to be effective (pending `patchsak` test)
- Proxmark3 HF antenna is non-functional; verification uses ACR122U only
- Rebooting the phone restores stock firmware (by design — safety net)

## Recovery

If anything goes wrong after a flash operation:
1. **Reboot the phone** — the HAL automatically re-flashes stock firmware from `/vendor`
2. **Or**: `adb shell "su -c '/data/local/tmp/exploit_writer recover'"`

No chip damage or permanent boot regression has been observed across all testing.
