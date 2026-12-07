#!/bin/bash
# Test MIFARE Classic detection and data reading via S3NRN82 firmware
# Run on device with root: adb shell "su -c 'bash /data/local/tmp/test_mifare_classic.sh'"

set -e

echo "=========================================="
echo "  MIFARE Classic 1K Test"
echo "=========================================="
echo ""
echo "Place a MIFARE Classic 1K card (e.g., EM-Marine, HID, or any MFC) on the back of your Galaxy A10"
echo ""

# Check for nfc-discover
if command -v nfc-discover >/dev/null 2>&1; then
    echo "[✓] nfc-discover is available"
else
    echo "[✗] nfc-discover not found (trying alternatives...)"
fi

echo ""
echo "=== Step 1: NCI Tag Discovery ==="

# Start logcat to capture NFC events
if command -v logcat >/dev/null 2>&1; then
    echo "Starting logcat for NFC events..."
    LOGFILE=$(mktemp)
    logcat -b all -s NFCC -d > "$LOGFILE" 2>&1 &
    LOGPID=$!
    echo "   Log capture PID: $LOGPID"
fi

echo "   Waiting for tag discovery..."
sleep 3

# Attempt to trigger tag detection via NCI intent
echo ""
echo "Sending NFC_INTENT_DISCOVERED intent to prompt scanning..."
if command -v am >/dev/null 2>&1; then
    am broadcast -a android.nfc.NFC_INTENT_DISCOVERED
else
    echo "   (am not available, skipping)"
fi

sleep 2

echo ""
echo "=== Step 2: Check for tag events ==="

if [ -f "$LOGFILE" ]; then
    TAG_EVENTS=$(grep -iE "tag.*discover|nfcc.*tag|uid\|type" "$LOGFILE" 2>/dev/null || echo "")
    if [ -n "$TAG_EVENTS" ]; then
        echo "[✓] Found tag events:"
        echo "$TAG_EVENTS" | head -10
    else
        echo "[✗] No tag events detected"
    fi
    
    # Kill logcat process
    kill $LOGPID 2>/dev/null || true
fi

echo ""
echo "=== Step 3: Try nfc-discover (if available) ==="
if command -v nfc-discover >/dev/null 2>&1; then
    echo "Running nfc-discover..."
    nfc-discover | head -20
else
    echo "(nfc-discover not available)"
fi

echo ""
echo "=== Step 4: Check for Crypto1-specific events ==="
echo "Looking for MIFARE Classic / Crypto1 triggers..."

# The injected state machine should trigger on any tag presence
# Look for successful handshake events
if [ -f "$LOGFILE" ]; then
    echo "   Checking for handshake success..."
    grep -iE "handshake|crypto1|mifare_classic|mfc" "$LOGFILE" 2>/dev/null || echo "   (none found)"
fi

echo ""
echo "=========================================="
echo "=== RESULTS ==="
echo "=========================================="

# Determine success based on what we found
if [ -n "$TAG_EVENTS" ]; then
    echo "[✓] Tag detection appears to be working"
elif command -v nfc-discover >/dev/null 2>&1; then
    echo "[?] nfc-discover output was empty or suppressed"
else
    echo "[✗] No tag events detected"
fi

echo ""
echo "=== Expected if Crypto1 injection succeeded ==="
echo "  - Tag UID: 4 bytes (e.g., AA BB CC DD)"
echo "  - Type: MIFARE Classic 1K"
echo "  - Data blocks 0x03-0x0F readable"

echo ""
echo "=== If nothing appeared ==="
echo "  Possible reasons:"
echo "    1. State machine didn't trigger (check firmware patch)"
echo "    2. Card is too far (>2cm)"
echo "    3. Wrong card type (e.g., MIFARE DESFire, not Classic)"
echo "    4. NFC antenna not aligned"

echo ""
echo "=== Quick verification ==="
echo "Try these:"
echo "  - Move card closer to the back of phone"
echo "  - Try a different MIFARE Classic card (e.g., EM-Marine)"
echo "  - Check if 'nfc-discover' works on stock Android"
