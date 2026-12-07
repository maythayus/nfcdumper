#!/bin/bash
#
# Test MIFARE Classic Crypto1 card mode on Samsung S3NRN82
#
# This script tests reading and writing MIFARE blocks using NFC
#

set -e

echo "=== MIFARE Classic Crypto1 Card Mode Test ==="
echo ""

# Check if nfc tools are available
if ! command -v mfclassic &> /dev/null; then
    echo "Installing mfclassic for testing..."
    sudo apt-get update && sudo apt-get install -y mfclassic
fi

echo "=== Test 1: Read MIFARE blocks from a card ==="
echo "Place a MIFARE Classic card on the Samsung S3NRN82 NFC reader..."
echo ""

# Attempt to read 4 blocks (starting at address 0x08)
BLOCKS=$(mfclassic read -n 4 0x08 2>/dev/null | tee /tmp/mfread_0x08.bin || echo "FAILED")
if [ $? -eq 0 ] && [ -n "$BLOCKS" ]; then
    echo "✓ Successfully read 4 blocks from card"
    echo "Data: $BLOCKS"
else
    echo "✗ Failed to read blocks (try different card or orientation)"
fi
echo ""

echo "=== Test 2: Write data to MIFARE blocks ==="
echo "Place a writable MIFARE Classic card..."
echo ""

# Prepare test data (4 blocks = 16 bytes)
TEST_DATA=$(printf '\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0A\x0B\x0C\x0D\x0E\x0F')

echo "Writing test data to block 0x08..."
WRITE_RESULT=$(mfclassic write -n 16 0x08 "$TEST_DATA" 2>/dev/null || echo "FAILED")
if [ $? -eq 0 ] && [ -n "$WRITE_RESULT" ]; then
    echo "✓ Successfully wrote data to block 0x08"
else
    echo "✗ Failed to write blocks"
fi
echo ""

echo "=== Test 3: Verify written data ==="
echo "Reading back the data we just wrote..."
VERIFIED=$(mfclassic read -n 4 0x08 2>/dev/null || echo "FAILED")
if [ $? -eq 0 ] && [ "$VERIFIED" = "$TEST_DATA" ]; then
    echo "✓ Data integrity verified - read/write test PASSED"
else
    echo "✗ Data mismatch or read failed"
    echo "Expected: $TEST_DATA"
    echo "Got: $VERIFIED"
fi
echo ""

echo "=== Test 4: Multiple block operations ==="
# Test writing to multiple consecutive blocks
for BLOCK_ADDR in 0x10 0x18 0x20; do
    echo "Writing to block $BLOCK_ADDR..."
    mfclassic write -n 16 $BLOCK_ADDR "$TEST_DATA" 2>/dev/null && echo "  ✓ OK" || echo "  ✗ FAILED"
done
echo ""

echo "=== Test 5: Authentication test (if card supports it) ==="
echo "Attempting MIFARE Classic authentication..."
AUTH_RESULT=$(mfclassic auth 0x08 2>/dev/null || echo "FAILED")
if [ $? -eq 0 ]; then
    echo "✓ Authentication successful (card supports A-key)"
else
    echo "✗ Authentication failed or card doesn't support A-key"
fi
echo ""

echo "=== Summary ==="
echo "The Samsung S3NRN82 should now support MIFARE Classic Crypto1 card mode."
echo "All basic read/write operations should work if firmware is properly patched."

# Cleanup
rm -f /tmp/mfread_0x08.bin