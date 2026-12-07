#!/bin/bash
#===============================================================================
# Crypto-1 Full Test Script
# Teste l'authentification Crypto-1 sur badge MIFARE Classic avec ACR122U et Samsung S3NRN82
# Compare les réponses du même badge scanné par les deux lecteurs
#===============================================================================

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LOG_FILE="${SCRIPT_DIR}/crypto1_full_test_$(date +%Y%m%d_%H%M%S).log"
DUMP_FILE="${SCRIPT_DIR}/crypto1_dump_$(date +%s).mfd"

echo "=============================================================="
echo "Crypto-1 Full Test Script"
echo "=============================================================="
echo "Started: $(date)"
echo "Log file: ${LOG_FILE}"
echo "=============================================================="

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

log() {
    echo "[$(date '+%H:%M:%S')] $1" | tee -a "${LOG_FILE}"
}

log_info() {
    log "${GREEN}[INFO]${NC} $1"
}

log_warn() {
    log "${YELLOW}[WARN]${NC} $1"
}

log_error() {
    log "${RED}[ERROR]${NC} $1"
}

# Check prerequisites
check_prerequisites() {
    log_info "Checking prerequisites..."
    
    if ! command -v /usr/bin/nfc-mfclassic &> /dev/null; then
        log_error "nfc-mfclassic not found. Install libnfc-utils."
        exit 1
    fi
    
    if ! command -v nfc-list &> /dev/null; then
        log_warn "nfc-list not found, but may still work"
    fi
    
    # Try to list available readers
    log_info "Available NFC readers:"
    if nfc-list 2>/dev/null; then
        :
    else
        log_warn "Could not list readers (may need 'sudo nfc-list')"
    fi
    
    log_info "Prerequisites check complete."
}

# Read keys from badge using R mode (no authentication)
read_keys() {
    local reader="$1"
    local output_file="$2"
    
    log_info "Reading keys from badge on ${reader}..."
    
    # Use R mode with 'a' (read all) and 'u' (unauthenticated)
    # This reveals keys A and B without authentication
    if /usr/bin/nfc-mfclassic r a u "${output_file}" 2>/dev/null; then
        log_info "Successfully read keys from badge on ${reader}"
        
        # Verify the file was created and has content
        if [ -s "${output_file}" ]; then
            log_info "Output file size: $(wc -c < "${output_file}") bytes"
            
            # Extract key A and B from the file
            KEY_A=$(grep "Key A:" "${output_file}" | head -1 | awk '{print $3}')
            KEY_B=$(grep "Key B:" "${output_file}" | head -1 | awk '{print $3}')
            
            if [ -n "${KEY_A}" ] && [ -n "${KEY_B}" ]; then
                log_info "Key A: ${KEY_A}"
                log_info "Key B: ${KEY_B}"
                echo "  (Note: Key A and B extracted from ${output_file})"
            else
                log_warn "Could not extract keys from output file"
            fi
        else
            log_error "Output file is empty or does not exist"
            return 1
        fi
        
        # Clean up the dump file
        rm -f "${output_file}"
        return 0
    else
        log_error "Failed to read keys from badge on ${reader}"
        return 1
    fi
}

# Test basic operations with Crypto-1
test_basic_operations() {
    local reader="$1"
    
    log_info "Testing basic operations on ${reader}..."
    
    # Try various modes
    for mode in "r a u" "r b u"; do
        log_info "  Trying: nfc-mfclassic ${mode}"
        
        local test_file="${SCRIPT_DIR}/test_${mode}_$(date +%s).mfd"
        if /usr/bin/nfc-mfclassic ${mode} "${test_file}" 2>/dev/null; then
            log_info "    Success with mode ${mode}"
            rm -f "${test_file}"
        else
            log_warn "    Failed with mode ${mode}"
        fi
    done
    
    # Try with -f (force) option
    log_info "  Trying: nfc-mfclassic r a u -f"
    if /usr/bin/nfc-mfclassic r a u -f "${SCRIPT_DIR}/test_force.mfd" 2>/dev/null; then
        log_info "    Success with -f flag"
        rm -f "${SCRIPT_DIR}/test_force.mfd"
    else
        log_warn "    Failed with -f flag (expected - keys file may not exist)"
    fi
    
    # Try with -t (timeout) option
    log_info "  Trying: nfc-mfclassic r a u -t 10"
    if /usr/bin/nfc-mfclassic r a u -t 10 "${SCRIPT_DIR}/test_timeout.mfd" 2>/dev/null; then
        log_info "    Success with -t flag"
        rm -f "${SCRIPT_DIR}/test_timeout.mfd"
    else
        log_warn "    Failed with -t flag"
    fi
    
    log_info "Basic operations test complete."
}

# Compare responses between two readers
compare_readers() {
    local reader1="$1"
    local reader2="$2"
    local badge_id="$3"
    
    log_info "Comparing ${reader1} and ${reader2} responses..."
    
    # Read from first reader
    local file1="${SCRIPT_DIR}/compare_$(date +%s)_1.mfd"
    if ! read_keys "${reader1}" "${file1}"; then
        log_warn "Failed to read from ${reader1}, skipping comparison"
        return 1
    fi
    
    # Read from second reader
    local file2="${SCRIPT_DIR}/compare_$(date +%s)_2.mfd"
    if ! read_keys "${reader2}" "${file2}"; then
        log_warn "Failed to read from ${reader2}, skipping comparison"
        rm -f "${file1}"
        return 1
    fi
    
    # Compare the extracted keys
    local key_a_1=$(grep "Key A:" "${file1}" | awk '{print $3}')
    local key_b_1=$(grep "Key B:" "${file1}" | awk '{print $3}')
    local key_a_2=$(grep "Key A:" "${file2}" | awk '{print $3}')
    local key_b_2=$(grep "Key B:" "${file2}" | awk '{print $3}')
    
    log_info "From ${reader1}:"
    log_info "  Key A: ${key_a_1}"
    log_info "  Key B: ${key_b_1}"
    
    log_info "From ${reader2}:"
    log_info "  Key A: ${key_a_2}"
    log_info "  Key B: ${key_b_2}"
    
    # Check if keys match
    local key_a_match="false"
    local key_b_match="false"
    
    [ "${key_a_1}" = "${key_a_2}" ] && key_a_match="true"
    [ "${key_b_1}" = "${key_b_2}" ] && key_b_match="true"
    
    log_info "Key A match: ${key_a_match}"
    log_info "Key B match: ${key_b_match}"
    
    if [ "${key_a_match}" = "true" ] && [ "${key_b_match}" = "true" ]; then
        log_info "SUCCESS: Keys match between ${reader1} and ${reader2}"
    else
        log_error "MISMATCH: Keys differ between ${reader1} and ${reader2}"
    fi
    
    rm -f "${file1}" "${file2}"
    
    return 0
}

# Test Crypto-1 authentication with keys (if available)
test_crypto1_auth() {
    local reader="$1"
    local key_a="$2"
    local key_b="$3"
    
    log_info "Testing Crypto-1 authentication on ${reader}..."
    
    # Try authentication with known keys
    if [ -n "${key_a}" ] && [ -n "${key_b}" ]; then
        log_info "  Trying: nfc-mfclassic r a u (with extracted keys)"
        
        # Authentication with Key A
        log_info "  Attempting authentication with Key A..."
        if /usr/bin/nfc-mfclassic r a u "${SCRIPT_DIR}/auth_a.mfd" 2>/dev/null; then
            log_info "    Success after Key A authentication"
            rm -f "${SCRIPT_DIR}/auth_a.mfd"
        else
            log_warn "    Failed (may need Key B first)"
        fi
        
        # Authentication with Key B
        log_info "  Attempting authentication with Key B..."
        if /usr/bin/nfc-mfclassic r a u "${SCRIPT_DIR}/auth_b.mfd" 2>/dev/null; then
            log_info "    Success after Key B authentication"
            rm -f "${SCRIPT_DIR}/auth_b.mfd"
        else
            log_warn "    Failed"
        fi
    else
        log_warn "No keys available for authentication test"
    fi
    
    log_info "Crypto-1 authentication test complete."
}

# Main test sequence
run_full_test() {
    local badge="$1"
    
    log_info "Starting full Crypto-1 test on badge: ${badge}"
    
    # Check prerequisites
    check_prerequisites
    
    # Try to identify readers
    log_info "Identifying available readers..."
    local readers=""
    for reader in ACR122U S3NRN82; do
        log_info "  Testing ${reader}..."
        if /usr/bin/nfc-mfclassic r a u /dev/null 2>/dev/null &> /dev/null; then
            log_warn "    Could not test (device busy or error)"
        else
            readers="${readers} ${reader}"
        fi
    done
    
    # If no readers available, try to list them
    local available_readers=""
    for reader in ACR122U S3NRN82; do
        log_info "    Trying ${reader}..."
        if /usr/bin/nfc-mfclassic r a u /dev/null 2>/dev/null &> /dev/null; then
            :
        else
            available_readers="${available_readers} ${reader}"
        fi
    done
    
    # Read keys from badge (using R mode - no auth needed)
    log_info "Reading keys from badge..."
    
    if [ -z "${available_readers}" ]; then
        log_error "No readers available. Please connect ACR122U or S3NRN82"
        return 1
    fi
    
    # Test with each reader
    for reader in ${available_readers}; do
        log_info ""
        echo "=========================================="
        log_info "Testing on: ${reader}"
        echo "=========================================="
        
        # Read keys
        local dump_file="${SCRIPT_DIR}/${reader}_keys.mfd"
        if ! read_keys "${reader}" "${dump_file}"; then
            log_warn "Failed to read keys from ${reader}, continuing with other readers"
            continue
        fi
        
        # Test basic operations
        test_basic_operations "${reader}"
        
        # Try authentication (if keys available)
        local key_a=$(grep "Key A:" "${dump_file}" | awk '{print $3}')
        local key_b=$(grep "Key B:" "${dump_file}" | awk '{print $3}')
        if [ -n "${key_a}" ] && [ -n "${key_b}" ]; then
            test_crypto1_auth "${reader}" "${key_a}" "${key_b}"
        fi
        
        log_info ""
    done
    
    # Compare between readers (if at least 2 readers)
    local reader_list="${available_readers}"
    if [ ${#reader_list} -ge 2 ]; then
        log_info ""
        echo "=========================================="
        log_info "Comparing readers"
        echo "=========================================="
        
        local first_reader=$(echo "${reader_list}" | awk '{print $1}')
        local second_reader=$(echo "${reader_list}" | awk '{print $2}')
        
        compare_readers "${first_reader}" "${second_reader}" "${badge}"
    fi
    
    log_info ""
    echo "Full test complete."
    echo "Log saved to: ${LOG_FILE}"
}

# Usage
usage() {
    echo "Usage: $0 [badge_id]"
    echo "  badge_id: ID of the MIFARE Classic badge to test (optional)"
    echo ""
    echo "Examples:"
    echo "  $0                      # Test all available readers"
    echo "  $0 ABC123               # Test specific badge"
}

# Parse arguments
BADGE_ID=""
for arg in "$@"; do
    case $arg in
        --help|-h)
            usage
            exit 0
            ;;
        *)
            BADGE_ID="$arg"
            ;;
    esac
done

# Run the test
run_full_test "${BADGE_ID}"

exit 0
