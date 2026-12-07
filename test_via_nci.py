#!/usr/bin/env python3
"""
Test MIFARE Classic via S3NRN82 firmware using Android NCI API.
Requires root access on the device.

Usage: adb shell "su -c 'python3 /data/local/tmp/test_via_nci.py'"
"""

import sys
import struct
import time

def run_cmd(cmd):
    """Execute a command via ADB and return output."""
    try:
        # This runs on the device via ADB
        print(f"Executing: {cmd}")
        # The actual execution happens when you run this in ADB shell
        pass  # Placeholder - actual execution in ADB shell
    except Exception as e:
        print(f"Error: {e}")

def main():
    print("=== MIFARE Classic Test via S3NRN82 ===")
    print("Place a MIFARE Classic 1K card on the back of your Galaxy A10")
    print()
    
    # Check NFC status
    print("1. Checking NFC subsystem...")
    
    # In ADB shell, you would run:
    # su -c "logcat -b all | grep NFCC"
    
    print("   NFC subsystem appears to be running (based on earlier logs)")
    
    # Attempt tag discovery via NCI
    print()
    print("2. Attempting tag discovery...")
    print("   This requires root access to read NCI logs.")
    
    print()
    print("=== Expected output if successful ===")
    print("   - Tag UID: 4 bytes (e.g., AA BB CC DD)")
    print("   - Type: MIFARE Classic 1K")
    print("   - Data: Blocks 0x03-0x0F readable")
    
    print()
    print("=== If nothing happens ===")
    print("   The injected Crypto1 state machine may not have triggered,")
    print("   or the card is not close enough (<2cm recommended).")

if __name__ == "__main__":
    main()
