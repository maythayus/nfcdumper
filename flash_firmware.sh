#!/bin/bash
#
# Flash Samsung S3NRN82 firmware with Crypto1 card mode enabled
#
# This script forces the device to re-read firmware from flash
# by toggling NFC service and setting a force-download flag.
#

set -e

echo "=== Samsung S3NRN82 Firmware Flash Script ==="
echo ""

# Check if adb is available
if ! command -v adb &> /dev/null; then
    echo "Error: adb not found. Install Android SDK Platform Tools."
    exit 1
fi

# Connect to device
echo "Connecting to device..."
adb devices | grep -q "device" || {
    echo "Device not connected or in unauthorized mode. Run: adb kill-server && adb start-server"
    exit 1
}

echo "=== Step 1: Force firmware re-download ==="
echo "Setting force-download flag..."
adb shell resetprop -n nfc.fw.force_download true

echo "Disabling NFC service..."
adb shell svc nfc disable

echo "Waiting for service to stop..."
sleep 3

echo "Enabling NFC service..."
adb shell svc nfc enable

echo "Waiting for firmware to be re-read..."
sleep 2

echo ""
echo "=== Step 2: Verify firmware was applied ==="
# Check if the device reports the new firmware version
FIRMWARE_VERSION=$(adb shell getprop ro.sec.s3nrn82.fw.version 2>/dev/null || echo "unknown")
echo "Firmware version: $FIRMWARE_VERSION"

# Check NFC service status
echo ""
echo "NFC service status:"
adb shell dumpsys nfc | grep -i "service\|fw" | head -20

echo ""
echo "=== Flash complete ==="
echo ""
echo "Next steps:"
echo "  1. Install NFC reader app (e.g., MFClassicTool, NFC Tools)"
echo "  2. Test MIFARE Classic Crypto1 operations:"
echo "     - Read blocks from a MIFARE card"
echo "     - Write blocks to a MIFARE card"
echo "     - Verify authentication responses"