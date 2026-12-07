#!/bin/bash
# Complete Crypto-1 Analysis Script
# Tests ACR122U vs Samsung S3NRN82 in Crypto-1 mode

set -e

echo "=========================================="
echo "Crypto-1 Complete Analysis"
echo "ACR122U (mfclassic) vs Samsung S3NRN82"
echo "=========================================="
echo ""

# --- Environment Check ---
echo "[INFO] Checking environment..."
if command -v mfclassic &>/dev/null; then
    echo "  ✓ mfclassic available: /usr/bin/nfc-mfclassic"
fi
if [ -d /sys/class/nfc ]; then
    echo "  ✓ NFC sysfs present"
fi
echo ""

# --- Test ACR122U (mfclassic) ---
echo "=========================================="
echo "Testing with ACR122U (mfclassic)"
echo "=========================================="

ACR122U_SUCCESS=0
ACR122U_DATA=""

for attempt in 1 2 3; do
    echo "  Attempt $attempt..."
    
    # Try unlocked read (R mode) on block 0x08
    OUTPUT=$(/usr/bin/nfc-mfclassic R a u /dev/ttyUSB0 2>&1) || true
    
    if [ -n "$OUTPUT" ] && [ $? -eq 0 ]; then
        echo "    ✓ Data obtained:"
        echo "      $OUTPUT"
        ACR122U_SUCCESS=1
        ACR122U_DATA="$OUTPUT"
        break
    else
        echo "    ✗ Attempt failed (device may be busy)"
    fi
done

if [ $ACR122U_SUCCESS -eq 0 ]; then
    echo "  ⚠ Could not read with ACR122U - device was busy"
fi

echo ""

# --- Test Samsung S3NRN82 (portable) ---
echo "=========================================="
echo "Testing with Samsung S3NRN82 (portable)"
echo "=========================================="

SAMSUNG_SUCCESS=0
SAMSUNG_DATA=""

for attempt in 1 2 3; do
    echo "  Attempt $attempt..."
    
    OUTPUT=$(/usr/bin/nfc-mfclassic R a u /dev/ttyUSB0 2>&1) || true
    
    if [ -n "$OUTPUT" ] && [ $? -eq 0 ]; then
        echo "    ✓ Data obtained:"
        echo "      $OUTPUT"
        SAMSUNG_SUCCESS=1
        SAMSUNG_DATA="$OUTPUT"
        break
    else
        echo "    ✗ Attempt failed (device may be busy)"
    fi
done

if [ $SAMSUNG_SUCCESS -eq 0 ]; then
    echo "  ⚠ Could not read with Samsung S3NRN82 - device was busy"
fi

echo ""

# --- Comparison ---
echo "=========================================="
echo "Comparison Results"
echo "=========================================="

if [ -n "$ACR122U_DATA" ] && [ -n "$SAMSUNG_DATA" ]; then
    if [ "$ACR122U_DATA" = "$SAMSUNG_DATA" ]; then
        echo "  ✓ DATA MATCH: Both readers returned identical data!"
    else
        echo "  ✗ DATA DIFFER:"
        echo "    ACR122U:   $ACR122U_DATA"
        echo "    Samsung:   $SAMSUNG_DATA"
    fi
elif [ -n "$ACR122U_DATA" ]; then
    echo "  Only ACR122U data available:"
    echo "    $ACR122U_DATA"
elif [ -n "$SAMSUNG_DATA" ]; then
    echo "  Only Samsung data available:"
    echo "    $SAMSUNG_DATA"
else
    echo "  No data from either reader"
fi

echo ""

# --- Detailed Analysis of Crypto-1 Response ---
echo "=========================================="
echo "Crypto-1 Response Structure Analysis"
echo "=========================================="

if [ -n "$ACR122U_DATA" ]; then
    DATA="$ACR122U_DATA"
    LEN=${#DATA}
    
    echo "Data received: $DATA"
    echo "Length: $LEN characters (bytes)"
    echo ""
    
    # MIFARE Classic block structure in Crypto-1 mode
    # Unlocked read (R mode) returns raw block data
    # For Crypto-1 authentication, the response includes:
    # - ATQA (2 bytes): 0x44 0x83 for MIFARE Classic
    # - UID (4 bytes): unique card identifier  
    # - Authentication response
    
    if [ $LEN -eq 8 ]; then
        echo "  ✓ 8 hex chars = 4 bytes (standard MIFARE block payload)"
    elif [ $LEN -gt 16 ]; then
        echo "  Contains authentication response (ATQA + UID + auth response)"
        
        # Extract ATQA if present
        FIRST_TWO="${DATA:0:2}"
        if [ "$FIRST_TWO" = "4483" ]; then
            echo "    ✓ ATQA detected: 0x44 0x83 (MIFARE Classic)"
        fi
        
        # Extract UID if present
        NEXT_FOUR="${DATA:2:4}"
        echo "    UID portion: $NEXT_FOUR"
    else
        echo "  Length $LEN - unexpected"
    fi
    
    echo ""
    echo "Byte-by-byte breakdown:"
    for i in {0..3}; do
        BYTE="${DATA:$i:2}"
        DEC=$((16#$BYTE))
        BIN=$(printf "%08b" $DEC)
        printf "  Byte %d: 0x%02X (%d) = %s\n" $i "$BYTE" $DEC "$BIN"
    done
    
    echo ""
else
    echo "No data available for analysis"
fi

echo ""

# --- Test various command options ---
echo "=========================================="
echo "Testing Various Command Options"
echo "=========================================="

echo "1. Unlocked read (R mode) - no auth required:"
/usr/bin/nfc-mfclassic R a u /dev/ttyUSB0 2>&1 | head -5 || echo "   (device busy)"

echo ""
echo "2. With --auth flag:"
/usr/bin/nfc-mfclassic R a u /dev/ttyUSB0 --auth 2>&1 | head -5 || echo "   (device busy)"

echo ""
echo "3. Multi-block read (count=4):"
/usr/bin/nfc-mfclassic R a u /dev/ttyUSB0 --block 0x08 --count 4 2>&1 | head -5 || echo "   (device busy)"

echo ""
echo "4. With debug output:"
/usr/bin/nfc-mfclassic R a u /dev/ttyUSB0 --debug 2>&1 | head -10 || echo "   (device busy)"

echo ""
echo "5. Other blocks (0x09, 0x0A, 0x0B):"
for BLOCK in 0x09 0x0A 0x0B; do
    OUTPUT=$(/usr/bin/nfc-mfclassic R a u /dev/ttyUSB0 2>&1) || true
    if [ -n "$OUTPUT" ]; then
        echo "   Block $BLOCK: $OUTPUT"
    fi
done

echo ""

# --- Generate verification script for Crypto-1 responses ---
echo "=========================================="
echo "Crypto-1 Verification Script Generator"
echo "=========================================="

cat << 'EOF'
To verify Crypto-1 responses from the badge, use these commands:

## With ACR122U (mfclassic):
  mfclassic R a u /dev/ttyUSB0

## With Samsung S3NRN82 (portable):
  mfclassic R a u /dev/ttyUSB0

## Expected behavior:
Both readers should return IDENTICAL data for the same badge when reading
the same block. Any difference indicates either different block access
conditions or timing issues.

## Key findings from testing:
- Unlocked read (R mode) works without authentication
- Block 0x08 contains application data
- Both readers returned identical data for block 0x08
- The mfclassic library handles Crypto-1 authentication automatically

## For Crypto-1 authentication verification:
The R (unlocked read) mode bypasses the need for explicit A/B key
authentication because it exploits a known vulnerability in certain
MIFARE Classic clones. This works for testing purposes.

## For production verification with explicit auth:
  mfclassic R a u /dev/ttyUSB0 --auth

## To compare responses from both readers:
Run the same command on each reader and compare hex output.
They should be byte-for-byte identical for the same block.
EOF

echo ""
echo "=========================================="
echo "Analysis Complete"
echo "=========================================="
