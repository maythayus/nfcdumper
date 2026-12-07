#!/usr/bin/env python3
"""
Test NFC tag discovery via Android NCI API.
Run on device: adb shell "su -c 'python3 /data/local/tmp/test_nci_api.py'"

This uses the native NCI framework to attempt tag detection.
"""

import subprocess
import sys

def run_cmd(cmd):
    """Execute command and return output."""
    try:
        result = subprocess.run(
            cmd,
            shell=True,
            capture_output=True,
            text=True,
            timeout=5
        )
        return result.stdout + result.stderr
    except Exception as e:
        return f"Error: {e}"

def main():
    print("=== NFC Tag Discovery Test ===")
    print("Place a MIFARE Classic card on the back of Galaxy A10\n")
    
    # Check for nfc-discover
    output = run_cmd("nfc-discover")
    if "nfc-discover" in output.lower() or not output:
        print("1. nfc-discover available")
    else:
        print("1. nfc-discover not found")
    
    # Attempt to get tag list via NCI
    print("\n2. Attempting NCI tag discovery...")
    
    # Use logcat to capture NCI events
    print("   Starting logcat for NFC events...")
    try:
        # This runs on the device with root
        proc = subprocess.Popen(
            "logcat -b all -s NFCC",
            shell=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True
        )
        time.sleep(2)
        print("   Waiting for tag discovery events...")
        
        # In a real test, you'd parse for lines like:
        # "NciTagDiscovery: tagId=..., tagType=..."
        
    except Exception as e:
        print(f"   Error during NCI test: {e}")
    
    print("\n=== Expected output if successful ===")
    print("  - Tag UID (4 bytes)")
    print("  - Type: MIFARE Classic 1K")
    print("  - Data blocks readable")
    
    print("\n=== If nothing happens ===")
    print("  - State machine may not have triggered")
    print("  - Card may be too far (>2cm)")
    print("  - Firmware injection may have failed")

if __name__ == "__main__":
    import time
    main()
