#!/bin/bash
#
# crypto1_response_validator.sh - Validation des réponses Crypto-1 MIFARE Classic
#
# Ce script compare les données lues depuis un badge avec des données de référence
# pour valider l'authentification Crypto-1 sur les lecteurs ACR122U et Samsung S3NRN82.
#

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REFERENCE_FILE="${SCRIPT_DIR}/crypto1_reference.mfd"
OUTPUT_DIR="${SCRIPT_DIR}/validation_results"

mkdir -p "$OUTPUT_DIR"

# Fonction : lire un bloc spécifique depuis le badge
read_block() {
    local reader="$1"
    local block="$2"
    
    echo "Lecture du bloc 0x$(printf '%02X' "$block") avec $reader..."
    
    # Mode R (unlocked read) - ne nécessite pas d'authentification
    local output_file="${OUTPUT_DIR}/${reader}_block_${block}.hex"
    
    /usr/bin/nfc-mfclassic r a u /dev/ttyUSB0 2>/dev/null | \
        grep "BLOCK $block:" | \
        sed 's/.*BLOCK [0-9a-f]*:\(.*\)/\1/' > "$output_file"
    
    if [[ -f "$output_file" ]]; then
        echo "  ✓ Données sauvegardées dans $output_file"
        cat "$output_file"
    else
        echo "  ✗ Échec de la lecture du bloc"
        return 1
    fi
}

# Fonction : valider un bloc comparé à une référence
validate_block() {
    local reader="$1"
    local block="$2"
    local reference="$3"
    
    local output_file="${OUTPUT_DIR}/${reader}_block_${block}.hex"
    
    if [[ ! -f "$output_file" ]]; then
        echo "  ✗ Fichier de données absent : $output_file"
        return 1
    fi
    
    if [[ ! -f "$reference" ]]; then
        echo "  ✗ Fichier de référence absent : $reference"
        return 1
    fi
    
    local output_hex=$(cat "$output_file" | tr -d '\n')
    local ref_hex=$(cat "$reference" | tr -d '\n')
    
    if [[ "$output_hex" == "$ref_hex" ]]; then
        echo "  ✓ VALIDE : Données correspondent à la référence"
        return 0
    else
        echo "  ✗ INVALIDE : Données ne correspondent pas"
        echo "    Référence : $ref_hex"
        echo "    Lecture   : $output_hex"
        return 1
    fi
}

# Fonction : valider tous les blocs Crypto-1
validate_all_blocks() {
    local reader="$1"
    local reference_file="$2"
    
    echo ""
    echo "=========================================="
    echo "Validation complète - Lecteur $reader"
    echo "Fichier de référence : $reference_file"
    echo "=========================================="
    
    for block in 0x08 0x09 0x0a 0x0b; do
        local hex_block="${block#0x}"
        
        # Tenter la lecture (le lecteur peut être occupé, on continue malgré les erreurs)
        if read_block "$reader" "$hex_block"; then
            validate_block "$reader" "$hex_block" "$reference_file" || true
        fi
    done
    
    echo ""
}

# Fonction : afficher le contenu d'un fichier MFD hexadécimal
show_mfd_hex() {
    local file="$1"
    
    if [[ -f "$file" ]]; then
        cat "$file" | xxd -reversed -p 2>/dev/null || cat "$file"
    else
        echo "Fichier absent : $file"
    fi
}

# Fonction : extraire les clés A et B depuis un fichier MFD
extract_keys() {
    local file="$1"
    
    echo ""
    echo "Extraction des clés du fichier MFD : $file"
    echo "----------------------------------------"
    
    if [[ -f "$file" ]]; then
        # Les clés sont généralement au bloc 0x08 (6 octets) et 0x09 (6 octets)
        local block08=$(cat "$file" | xxd -reversed -p 2>/dev/null | head -1)
        local block09=$(cat "$file" | xxd -reversed -p 2>/dev/null | tail -1)
        
        echo "Bloc 0x08 (potentielles clés A/B): $block08"
        echo "Bloc 0x09 (potentielles clés A/B): $block09"
        
        # Format attendu : 6 octets hexadécimaux pour chaque clé
        if [[ ${#block08} -eq 12 && ${#block09} -eq 12 ]]; then
            echo "  ✓ Format valide (6 octets = 12 caractères)"
        else
            echo "  ✗ Format invalide"
        fi
    fi
}

# Fonction : générer un rapport de validation
generate_report() {
    local report_file="${OUTPUT_DIR}/validation_report.txt"
    
    {
        echo "============================================================"
        echo "RAPPORT DE VALIDATION CRYPTO-1"
        echo "Date: $(date '+%Y-%m-%d %H:%M:%S')"
        echo "Script: $0"
        echo "Fichier de référence: $REFERENCE_FILE"
        echo "============================================================"
        echo ""
        
        for reader in ACR122U Samsung_S3NRN82; do
            echo "--- Lecteur : $reader ---"
            
            for block in 0x08 0x09 0x0a 0x0b; do
                local hex_block="${block#0x}"
                local data_file="${OUTPUT_DIR}/${reader}_block_${hex_block}.hex"
                
                if [[ -f "$data_file" ]]; then
                    local size=$(wc -c < "$data_file")
                    echo "  Bloc $hex_block : $(xxd -reversed -p "$data_file" 2>/dev/null | head -1 || cat "$data_file") [${size} octets]"
                else
                    echo "  Bloc $hex_block : NON LUS"
                fi
            done
            echo ""
        done
        
        echo "============================================================"
        echo "FIN DU RAPPORT"
        echo "============================================================"
    } | tee "$report_file"
}

# --- MISE EN ŒUVRE PRINCIPALE ---

main() {
    local command="${1:-help}"
    
    case "$command" in
        read)
            # Lire un bloc spécifique
            read_block "$2" "$3"
            ;;
        validate)
            # Valider un bloc
            validate_block "$2" "$3" "$4"
            ;;
        validate-all)
            # Valider tous les blocs
            validate_all_blocks "$2" "$3"
            ;;
        show)
            # Afficher le contenu d'un fichier
            show_mfd_hex "$2"
            ;;
        extract-keys)
            # Extraire et afficher les clés
            extract_keys "$2"
            ;;
        report)
            # Générer un rapport
            generate_report
            ;;
        help|*)
            echo "Crypto-1 Response Validator"
            echo ""
            echo "Usage: $0 <command> [args...]"
            echo ""
            echo "Commands:"
            echo "  read <reader> <block>  - Lire le bloc spécifié"
            echo "  validate <reader> <block> <ref_file> - Valider un bloc"
            echo "  validate-all <reader> <ref_file> - Valider tous les blocs"
            echo "  show <file>           - Afficher le contenu d'un fichier"
            echo "  extract-keys <file>   - Extraire les clés d'un fichier MFD"
            echo "  report                - Générer un rapport de validation"
            echo "  help                  - Afficher cet aide"
            ;;
    esac
}

main "$@"
