# Release Notes

## v1.2 — S3NRN82 firmware research (2026-12-08)

### What works

- **Magisk module** `magisk_module/s3nrn82-fw-emulator/` — systemless
  overlay of `/vendor/firmware/nfc/NFC_FW.bin`. Survives reboot, no
  `/vendor` remount required, clean uninstall path.
- **HAL force-flash pipeline** — fully reverse-engineered. Setting
  `nfc.fw.force_download=true` + bouncing the NFC HAL service causes
  `sec.android.hardware.nfc@1.2-service` to read the overlayed file,
  push it to the chip's bootloader, and iterate 36 flash sectors
  (151552 bytes) without errors.
- **SELinux path** — the HAL (domain `hal_nfc_default`) reads files
  mounted by Magisk under `system_file:s0`. No custom `sepolicy.rule`
  is needed on this device.
- **Crypto-1 reference** — `firmware/crypto1.c` and
  `firmware/test_crypto1.py` agree bit-for-bit on the LFSR state,
  encrypted nonce, and 3-pass authentication vectors (9 / 9 tests).
- **Bare-metal firmware skeleton** — `firmware/startup.s`,
  `firmware/linker.ld`, `firmware/main.c`, and `firmware/mifare.c`
  build with `arm-none-eabi-gcc` to a 2986-byte Cortex-M0 Thumb image
  (SP `0x20003000`, reset vector `0x00002041`).

### What is blocked

- **Custom firmware execution on the S3NRN82**. Writing the image to
  flash succeeds end-to-end (HAL logs show "F/W Updating… 143360 /
  151552 (95 %)" through to `FW_UPDATE → SERVICE` with no error), but
  after the chip reboots the stock firmware (`S.LSI 4.5.10`) is still
  reported by NCI. `persist.nfc.fw.download_complete` stays `false`
  and `nfc.fw.ver` is unchanged. The chip's immutable bootloader runs
  an internal integrity check and reverts to the stock copy.
- **Bypassing the integrity check** remains an open question — a
  parallel reverse-engineering workflow is running against the vendor
  HAL binaries (`nfc_nci_sec.so`, `libsec_hal*.so`,
  `sec.android.hardware.nfc@1.2-service`) to identify the hash /
  signature algorithm and whether it is HAL-side or chip-side. See
  the branch's open workflow task for findings.

### HAL findings (reproducible)

| Property | Value |
|----------|-------|
| `nfc.fw.ver` | `S.LSI 4.5.10` (stock, unchanged by our flash) |
| `nfc.fw.rfreg_ver` | `19/4/24/10.54.37` |
| `init.svc.nfc_hal_service` | `running` (HAL does not crash on our image) |
| `isSEN4_4_Bootloader` response | `82 0 1 0` (chip's bootloader status) |
| Flash trigger properties | `nfc.fw.force_download`, `nfc.fw.dfl` |
| Stock image | `/vendor/firmware/nfc/sec_s3nrn82_firmware.bin` (151852 B) |
| Fallback name HAL also looks for | `/vendor/firmware/nfc/NFC_FW.bin` |

### Hardware safety

Nothing observed during this session caused damage. The chip survived
multiple flash cycles. On every reboot the stock image is restored by
the bootloader, which is the designed-in rollback behavior. The clean
uninstall path is `rm -rf /data/adb/modules/s3nrn82-fw-emulator &&
reboot`.

### Alternatives if custom firmware stays blocked

Two paths that already work with the badge dump in hand:

1. **Proxmark3 Ultimate as the emulator** — `hf mf sim` against the
   dump produces a functional clone from the PC. Zero phone-side
   firmware required.
2. **Magic card Gen4 UFUID** — write the dump onto a programmable
   card, present it directly to the reader. Portable, no electronics
   during use.

The Android app in this repository is independent of either of these
and continues to work for read/dump workflows.

### Notable bug fixes carried from earlier branches

- `fix(crypto1)`: LFSR plaintext feedback corrected for
  encrypt/decrypt round-trip.
- `refactor(crypto1)`: Rewrote to match Proxmark3 crapto1 bit
  ordering exactly.
- `fix(android)`: AGP 8.7.2 + Maven mirror for reproducible builds.
- `fix(android)`: Guard the MIFARE emulator's nonce dispatch; add
  emulator tests under `android/app/src/test/java/com/nfcdumper/`.

---

## v1.1.0 (previous)

See the `v1.1.0` tag for the initial published release: core
reader/dumper, Crypto-1 known-answer tests, in-app dictionary dumper.

## v1.0 (initial)

See the `a2fdc8f` initial commit: `mfoc` nested A→B attack on
MIFARE Classic 1K/4K.
