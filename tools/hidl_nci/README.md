# HIDL NCI relay — Samsung S3NRN82

Proof-of-concept Java client that talks to `android.hardware.nfc@1.2::INfc`
(the Samsung NFC HAL) via `android.os.HwBinder`, from a root `app_process`
context. The HAL handles firmware download, ioctl, and mode transitions for
us — we only send/receive NCI frames.

## Why

Direct access to `/dev/sec-nfc` requires:
1. The right ioctl (SEC_NFC_SET_MODE = 0x40045301, mode=1 as direct value) —
   solved by the native `nfc_relay` binary.
2. Downloading the ~148 KB chip firmware before NCI commands are accepted —
   a significant reverse-engineering project.

Going through the HAL side-steps step 2 entirely: the HAL already knows how
to talk to this chip, we just borrow its session. The only requirement is
that no other client holds the HAL (so: `svc nfc disable` first).

## Build

```powershell
.\build.ps1
```

Produces `hidl_nci.dex`.

## Run

```powershell
adb push hidl_nci.dex /data/local/tmp/
adb shell "su -c 'svc nfc disable'"                             # release HAL
adb shell "su -c 'CLASSPATH=/data/local/tmp/hidl_nci.dex app_process / HidlNciTest'"
adb shell "su -c 'svc nfc enable'"                              # restore NFC
```

## Verified

- `open()` → NfcStatus=0
- Callback `sendEvent(event=0, status=0)` → OPEN_CPLT received
- `write(CORE_RESET_CMD 20 00 01 00)` → `sendData(40 00 03 00 10 00)` = CORE_RESET_RSP ok
- `write(CORE_INIT_CMD 20 01 00)` → 23-byte CORE_INIT_RSP (3 RF interfaces: NFCEE, Frame, ISO-DEP)

The chip identifies as NCI 1.0, FW version 4.5.10 (S.LSI vendor).

## Files

- `HidlNciTest.java` — the main test program
- `stubs/android/os/*.java` — minimal stubs for `@SystemApi` classes so
  javac can resolve symbols; they are not packaged into the dex (the real
  framework classes shadow them at runtime)
- `build.ps1` — javac + d8 pipeline
