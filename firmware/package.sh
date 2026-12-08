#!/bin/bash
# Package the custom firmware for flashing on the S3NRN82.
#
# Two methods:
#   1. With iskuri_header.bin: bypasses stock integrity check
#   2. With stock header: would need hash recalculation (not implemented)
#
# Usage: ./package.sh [output_name]

set -e

HEADER="../iskuri_header.bin"
PAYLOAD="fw_custom.bin"
OUTPUT="${1:-sec_s3nrn82_firmware.CUSTOM.bin}"
ORIGINAL="../sec_s3nrn82_firmware.ORIGINAL.bin"

if [ ! -f "$PAYLOAD" ]; then
    echo "ERROR: $PAYLOAD not found. Run 'make' first."
    exit 1
fi

if [ ! -f "$HEADER" ]; then
    echo "ERROR: $HEADER not found."
    exit 1
fi

PAYLOAD_SIZE=$(stat -f%z "$PAYLOAD" 2>/dev/null || stat -c%s "$PAYLOAD")
ORIGINAL_SIZE=$(stat -f%z "$ORIGINAL" 2>/dev/null || stat -c%s "$ORIGINAL")
HEADER_SIZE=352  # 0x160 bytes

echo "=== S3NRN82 Firmware Packager ==="
echo "Header:  $HEADER (iskuri bypass)"
echo "Payload: $PAYLOAD ($PAYLOAD_SIZE bytes)"
echo "Original size: $ORIGINAL_SIZE bytes"
echo ""

# Method 1: iskuri_header (640 bytes) + rest of original after 640 replaced by our code
# The iskuri header is 640 bytes, it replaces the first 640 bytes of the firmware.
# Our code payload starts at offset 0x160 (352) in the final firmware.

# Build: take iskuri_header.bin (640 bytes), then pad to 352 bytes if needed,
# then append our firmware payload, then pad to original size with 0xFF.

# Actually: iskuri_header.bin IS the first 640 bytes of the patched firmware.
# Our fw_custom.bin is code starting at load address 0x2000 = file offset 0x160.
# So: iskuri_header.bin[:352] + fw_custom.bin + padding to original size.

# Extract first 352 bytes of iskuri header (the download header part)
dd if="$HEADER" of=header_352.tmp bs=1 count=352 2>/dev/null

# Combine: header + our payload
cat header_352.tmp "$PAYLOAD" > combined.tmp

# Pad to original firmware size with 0xFF
COMBINED_SIZE=$(stat -f%z combined.tmp 2>/dev/null || stat -c%s combined.tmp)
PAD_SIZE=$((ORIGINAL_SIZE - COMBINED_SIZE))

if [ $PAD_SIZE -gt 0 ]; then
    dd if=/dev/zero bs=1 count=$PAD_SIZE 2>/dev/null | tr '\0' '\377' >> combined.tmp
elif [ $PAD_SIZE -lt 0 ]; then
    echo "WARNING: Custom firmware ($COMBINED_SIZE) exceeds original ($ORIGINAL_SIZE)!"
    echo "Truncating to original size."
    dd if=combined.tmp of="$OUTPUT" bs=1 count=$ORIGINAL_SIZE 2>/dev/null
    rm -f header_352.tmp combined.tmp
    echo "Output: $OUTPUT"
    exit 0
fi

mv combined.tmp "$OUTPUT"
rm -f header_352.tmp

echo "Output: $OUTPUT ($(stat -f%z "$OUTPUT" 2>/dev/null || stat -c%s "$OUTPUT") bytes)"
echo ""
echo "=== Flash instructions ==="
echo "1. adb push $OUTPUT /data/local/tmp/"
echo "2. adb shell su -c 'mount -o remount,rw /vendor'"
echo "3. adb shell su -c 'cp /vendor/firmware/sec_s3nrn82_firmware.bin /vendor/firmware/sec_s3nrn82_firmware.BACKUP.bin'"
echo "4. adb shell su -c 'cp /data/local/tmp/$OUTPUT /vendor/firmware/sec_s3nrn82_firmware.bin'"
echo "5. adb shell su -c 'resetprop -n nfc.fw.force_download true; svc nfc disable; sleep 3; svc nfc enable'"
echo ""
echo "=== Recovery ==="
echo "adb shell su -c 'cp /vendor/firmware/sec_s3nrn82_firmware.BACKUP.bin /vendor/firmware/sec_s3nrn82_firmware.bin'"
echo "adb shell su -c 'resetprop -n nfc.fw.force_download true; svc nfc disable; sleep 3; svc nfc enable'"
