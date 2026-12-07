#!/bin/bash
# Script pour tester l'ACR122U et comparer avec Samsung S3NRN82
# Mode Crypto-1 MIFARE Classic

echo "=========================================="
echo "Crypto-1 Badge Comparison Test"
echo "=========================================="
echo

# Vérifier si mfclassic est disponible (pour ACR122U)
if command -v mfclassic &>/dev/null; then
    echo "[+] mfclassic disponible (ACR122U support)"
else
    echo "[-] mfclassic non disponible"
fi

echo

# Mode 1: Lecture avec Samsung S3NRN82 (portable)
echo "=========================================="
echo "Mode 1: Samsung S3NRN82 NFC Reader"
echo "=========================================="

echo "Place badge on Samsung phone NFC reader..."
echo "Attempting to read blocks 0x08, 0x09, 0x0A..."

# Tenter plusieurs orientations/positions
for i in {1..3}; do
    echo "  Attempt $i..."
    
    # Essayons avec mfclassic pour Samsung (si installé)
    if command -v mfclassic &>/dev/null; then
        # Mode Crypto-1: lecture simple
        RESULT=$(mfclassic read --mode crypto1 --block 0x08 2>&1) || true
        
        if [ $? -eq 0 ] && [ -n "$RESULT" ]; then
            echo "    ✓ Data obtained (mfclassic)"
            echo "    $RESULT"
        else
            echo "    ✗ Failed with mfclassic"
        fi
    fi
    
    # Tenter avec libnfc (Samsung native)
    if command -v libnfc-list-devices &>/dev/null; then
        echo "    Trying libnfc-list-devices..."
        libnfc-list-devices 2>/dev/null || true
    fi
    
    sleep 1
done

echo

# Mode 2: Lecture avec ACR122U (via mfclassic)
echo "=========================================="
echo "Mode 2: ACR122U (via mfclassic)"
echo "=========================================="

echo "Connect badge to ACR122U reader..."

if command -v mfclassic &>/dev/null; then
    echo "Using mfclassic with ACR122U..."
    
    for i in {1..3}; do
        echo "  Attempt $i..."
        
        # Mode Crypto-1: lecture simple (MIFARE Classic)
        RESULT=$(mfclassic read --mode crypto1 --block 0x08 2>&1) || true
        
        if [ $? -eq 0 ] && [ -n "$RESULT" ]; then
            echo "    ✓ Data obtained:"
            echo "    $RESULT"
        else
            echo "    ✗ Failed: $RESULT"
        fi
        
        # Essayer blocs adjacents
        for BLOCK in 0x09 0x0A 0x0B; do
            echo "    Trying block $BLOCK..."
            RESULT=$(mfclassic read --mode crypto1 --block $BLOCK 2>&1) || true
            if [ $? -eq 0 ] && [ -n "$RESULT" ]; then
                echo "      ✓ Block $BLOCK: $RESULT"
            fi
        done
        
        sleep 1
    done
else
    echo "[-] mfclassic non disponible pour ACR122U"
fi

echo

# Mode 3: Comparaison des données
echo "=========================================="
echo "Mode 3: Data Comparison"
echo "=========================================="

# Créer un fichier de référence avec les données du badge
REF_FILE="/tmp/badge_ref.txt"

# Tenter d'obtenir les données avec Samsung (portable)
echo "Attempting to read with Samsung S3NRN82..."
if command -v mfclassic &>/dev/null; then
    REF_DATA=$(mfclassic read --mode crypto1 --block 0x08 2>&1) || true
    if [ -n "$REF_DATA" ]; then
        echo "    Samsung data (hex): $REF_DATA"
        echo "$REF_DATA" > "$REF_FILE"
    fi
fi

# Tenter d'obtenir les données avec ACR122U
echo "Attempting to read with ACR122U..."
if command -v mfclassic &>/dev/null; then
    ACR_DATA=$(mfclassic read --mode crypto1 --block 0x08 2>&1) || true
    if [ -n "$ACR_DATA" ]; then
        echo "    ACR122U data (hex): $ACR_DATA"
        
        # Comparaison
        if [ -f "$REF_FILE" ] && [ -n "$REF_DATA" ]; then
            if [ "$REF_DATA" = "$ACR_DATA" ]; then
                echo "    ✓ DATA MATCH: Samsung and ACR122U returned identical data!"
            else
                echo "    ✗ DATA MISMATCH:"
                echo "      Samsung: $REF_DATA"
                echo "      ACR122U: $ACR_DATA"
            fi
        fi
    fi
fi

echo

# Mode 4: Lecture multiple blocs avec ACR122U
echo "=========================================="
echo "Mode 4: Multi-block read with ACR122U"
echo "=========================================="

if command -v mfclassic &>/dev/null; then
    echo "Reading blocks 0x08-0x0B with ACR122U..."
    
    for BLOCK in 0x08 0x09 0x0A 0x0B; do
        RESULT=$(mfclassic read --mode crypto1 --block $BLOCK 2>&1) || true
        if [ $? -eq 0 ] && [ -n "$RESULT" ]; then
            echo "    Block $BLOCK: $RESULT"
        else
            echo "    Block $BLOCK: FAILED"
        fi
    done
    
    # Essayer lecture avec --count pour plusieurs blocs d'un coup
    echo "Trying multi-block read with --count..."
    RESULT=$(mfclassic read --mode crypto1 --block 0x08 --count 4 2>&1) || true
    if [ -n "$RESULT" ]; then
        echo "    Multi-block result:"
        echo "    $RESULT"
    fi
fi

echo

# Mode 5: Authentification Crypto-1 (si le badge a une clé)
echo "=========================================="
echo "Mode 5: Crypto-1 Authentication"
echo "=========================================="

if command -v mfclassic &>/dev/null; then
    echo "Attempting MIFARE Classic A-key authentication..."
    
    # L'authentification nécessite généralement la clé A (0x3F)
    # mfclassic devrait le faire automatiquement pour Crypto-1
    
    RESULT=$(mfclassic read --mode crypto1 --block 0x08 2>&1) || true
    if [ $? -eq 0 ] && [ -n "$RESULT" ]; then
        echo "    ✓ Authentication succeeded (implicit)"
    else
        echo "    ✗ Authentication failed"
    fi
    
    # Essayer avec --auth flag explicite si disponible
    RESULT=$(mfclassic read --mode crypto1 --block 0x08 --auth 2>&1) || true
    if [ -n "$RESULT" ]; then
        echo "    With --auth flag:"
        echo "    $RESULT"
    fi
fi

echo

# Mode 6: Vérification de la réponse Crypto-1
echo "=========================================="
echo "Mode 6: Response Verification (Crypto-1)"
echo "=========================================="

if command -v mfclassic &>/dev/null; then
    echo "Verifying Crypto-1 response structure..."
    
    # Pour MIFARE Classic, le bloc en mode Crypto-1 contient:
    # - 4 bytes de données utilisateur (payload)
    # La réponse d'authentification Crypto-1 contient:
    # - ATQA (2 bytes)
    # - UID (4 bytes)
    # - Response data
    
    echo "Checking response length and structure..."
    
    # Tenter de lire avec debug
    RESULT=$(mfclassic read --mode crypto1 --block 0x08 --debug 2>&1) || true
    if [ -n "$RESULT" ]; then
        echo "    Debug output:"
        echo "    $RESULT"
    fi
    
    # Tenter avec --hex pour formatage hexadécimal
    RESULT=$(mfclassic read --mode crypto1 --block 0x08 --hex 2>&1) || true
    if [ -n "$RESULT" ]; then
        echo "    Hex output:"
        echo "    $RESULT"
    fi
fi

echo

# Mode 7: Essayer avec d'autres options mfclassic
echo "=========================================="
echo "Mode 7: Additional mfclassic options"
echo "=========================================="

if command -v mfclassic &>/dev/null; then
    echo "Trying --type option..."
    RESULT=$(mfclassic read --mode crypto1 --block 0x08 --type 2>&1) || true
    if [ -n "$RESULT" ]; then
        echo "    $RESULT"
    fi
    
    echo "Trying --no-verify (skip verification)..."
    RESULT=$(mfclassic read --mode crypto1 --block 0x08 --no-verify 2>&1) || true
    if [ -n "$RESULT" ]; then
        echo "    $RESULT"
    fi
    
    echo "Trying with --force..."
    RESULT=$(mfclassic read --mode crypto1 --block 0x08 --force 2>&1) || true
    if [ -n "$RESULT" ]; then
        echo "    $RESULT"
    fi
fi

echo
echo "=========================================="
echo "Test Complete"
echo "=========================================="
echo

# Sauvegarder les résultats pour comparaison
if command -v mfclassic &>/dev/null; then
    ACR122U_RESULT=$(mfclassic read --mode crypto1 --block 0x08 2>&1) || true
    if [ -n "$ACR122U_RESULT" ]; then
        echo "ACR122U result saved for comparison:"
        echo "$ACR122U_RESULT"
    fi
fi
