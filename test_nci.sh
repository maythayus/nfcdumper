#!/bin/bash
# Test NCI tag discovery via Android API
# Run on device with root: adb shell "su -c 'bash /data/local/tmp/test_nci.sh'"

echo "=== NFC Tag Discovery Test ==="
echo "Place a MIFARE Classic card on the back of your Galaxy A10"
echo ""

# Check for nfc-discover
if command -v nfc-discover >/dev/null 2>&1; then
    echo "Found nfc-discover, running..."
    nfc-discover
else
    echo "nfc-discover not found. Trying alternatives..."
fi

# Attempt to trigger NCI discovery via intent broadcast
echo ""
echo "Sending NFC_INTENT_DISCOVERED intent..."
am broadcast -a android.nfc.NFC_INTENT_DISCOVERED

sleep 1

# Check for any NFC-related log output
echo ""
echo "Checking NFC logs (requires root)..."
if command -v logcat >/dev/null 2>&1; then
    logcat -b all | grep -i nfcc &
    PID=$!
    sleep 2
    logcat -b all | grep -i nfcc | tail -5
    kill $PID 2>/dev/null
fi

echo ""
echo "=== Expected ==="
echo "If firmware injection works: tag UID appears in output"
echo "If nothing: state machine may not have triggered or card too far"
