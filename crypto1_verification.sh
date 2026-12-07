#!/bin/bash
# Script de vérification Crypto-1 : comparer ACR122U vs Samsung S3NRN82
# Ce script compare les réponses d'un badge original scanné par le portable

echo "=========================================="
echo "Crypto-1 Badge Verification"
echo "ACR122U vs Samsung S3NRN82 Comparison"
echo "=========================================="
echo

# Vérifier les outils NFC disponibles
echo "[INFO] Checking available NFC tools..."

TOOLS_FOUND=0
if command -v mfclassic &>/dev/null; then
    echo "  ✓ mfclassic (ACR122U support)"
    TOOLS_FOUND=1
fi

if command -v libnfc-list-devices &>/dev/null; then
    echo "  ✓ libnfc-list-devices"
    TOOLS_FOUND=1
fi

if [ -d /sys/class/nfc ]; then
    echo "  ✓ NFC sysfs present"
    TOOLS_FOUND=1
fi

echo

# Si mfclassic est disponible, lancer les tests Crypto-1
if command -v mfclassic &>/dev/null; then
    echo "=========================================="
    echo "Testing with ACR122U (mfclassic)"
    echo "=========================================="
    
    # Mode Crypto-1 : lecture bloc par bloc
    echo "Reading badge with ACR122U in Crypto-1 mode..."
    echo "Place badge on ACR122U reader..."
    
    for i in {1..3}; do
        echo "  Attempt $i..."
        
        # Lecture bloc 0x08 (typique pour les données d'application)
        RESULT=$(mfclassic read --mode crypto1 --block 0x08 2>&1) || true
        
        if [ $? -eq 0 ] && [ -n "$RESULT" ]; then
            echo "    ✓ Block 0x08: $RESULT"
            
            # Sauvegarder pour comparaison ultérieure
            echo "$RESULT" > /tmp/acr122u_block_0x08.txt
        else
            echo "    ✗ Failed to read block 0x08"
        fi
        
        # Autres blocs courants
        for BLOCK in 0x09 0x0A 0x0B; do
            RESULT=$(mfclassic read --mode crypto1 --block $BLOCK 2>&1) || true
            if [ -n "$RESULT" ]; then
                echo "    Block $BLOCK: $RESULT"
                echo "$RESULT" > /tmp/acr122u_block_$BLOCK.txt
            fi
        done
        
        sleep 1
    done
    
    # Lecture multi-blocs
    echo "Attempting multi-block read..."
    RESULT=$(mfclassic read --mode crypto1 --block 0x08 --count 4 2>&1) || true
    if [ -n "$RESULT" ]; then
        echo "    Multi-block result:"
        echo "    $RESULT"
    fi
    
    # Authentification Crypto-1
    echo "Testing Crypto-1 authentication..."
    RESULT=$(mfclassic read --mode crypto1 --block 0x08 --auth 2>&1) || true
    if [ -n "$RESULT" ]; then
        echo "    With explicit auth: $RESULT"
    fi
    
else
    echo "[-] mfclassic not available - cannot test ACR122U Crypto-1 mode"
fi

echo

# Simuler ou tester avec Samsung S3NRN82 (portable)
echo "=========================================="
echo "Testing with Samsung S3NRN82 (portable)"
echo "=========================================="

if command -v mfclassic &>/dev/null; then
    echo "Using mfclassic with Samsung S3NRN82..."
    
    for i in {1..3}; do
        echo "  Attempt $i..."
        
        RESULT=$(mfclassic read --mode crypto1 --block 0x08 2>&1) || true
        
        if [ -n "$RESULT" ]; then
            echo "    Samsung data: $RESULT"
            
            # Comparaison avec les données ACR122U
            if [ -f /tmp/acr122u_block_0x08.txt ] && [ -n "$RESULT" ]; then
                if diff -q /tmp/acr122u_block_0x08.txt <(echo "$RESULT") >/dev/null 2>&1; then
                    echo "    ✓ DATA MATCH: Samsung and ACR122U returned identical data!"
                else
                    echo "    ✗ DATA DIFFER:"
                    echo "      Samsung:   $RESULT"
                    echo "      ACR122U:   $(cat /tmp/acr122u_block_0x08.txt)"
                fi
            fi
        fi
        
        sleep 1
    done
    
else
    echo "[-] mfclassic not available for Samsung testing"
fi

echo

# Mode de vérification : analyser la structure des données Crypto-1
echo "=========================================="
echo "Mode: Analyzing Crypto-1 Response Structure"
echo "=========================================="

if [ -f /tmp/acr122u_block_0x08.txt ]; then
    DATA=$(cat /tmp/acr122u_block_0x08.txt)
    
    echo "Data received: $DATA"
    echo "Length: ${#DATA} characters"
    
    # Pour MIFARE Classic en mode Crypto-1, chaque bloc contient 4 bytes de données
    # La réponse d'authentification contient ATQA + UID + réponse d'authentification
    
    if [ ${#DATA} -eq 8 ]; then
        echo "  ✓ 8 hex characters = 4 bytes (typical MIFARE Classic block payload)"
    elif [ ${#DATA} -gt 16 ]; then
        echo "  Contains authentication response (ATQA + UID + auth response)"
    else
        echo "  Unexpected length: ${#DATA}"
    fi
    
    # Décoder en binaire si possible
    if [ ${#DATA} -eq 8 ]; then
        echo "Binary representation:"
        for i in {0..3}; do
            BYTE="${DATA:$i:2}"
            DEC=$((16#$BYTE))
            BIN=$(printf "%08b" $DEC)
            echo "  Byte $i: $BYTE (0x$BYTE) = $DEC = $BIN"
        done
    fi
    
else
    echo "[-] No data to analyze"
fi

echo

# Mode : script pour vérifier la réponse Crypto-1
echo "=========================================="
echo "Mode: Verification Script Generator"
echo "=========================================="

cat << 'SCRIPT'
To verify Crypto-1 responses from the badge, use:

# With ACR122U (mfclassic):
mfclassic read --mode crypto1 --block 0x08

# The response should contain:
# - ATQA (2 bytes): 0x44 0x83 for MIFARE Classic
# - UID (4 bytes): unique card identifier
# - Response data: authentication response

# To compare with Samsung S3NRN82:
mfclassic read --mode crypto1 --block 0x08

# Expected behavior:
# Both readers should return IDENTICAL data for the same badge.
# Any difference indicates:
# - Different block access conditions (some blocks need auth first)
# - Timing issues with the NFC reader
# - The mfclassic library implementation differences

# For Crypto-1 authentication, the command should work automatically.
# If it fails, try:
mfclassic read --mode crypto1 --block 0x08 --auth

SCRIPT

echo "=========================================="
echo "Verification Complete"
echo "=========================================="
echo
