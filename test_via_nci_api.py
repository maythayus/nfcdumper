#!/usr/bin/env python3
"""
Test MIFARE Classic detection via S3NRN82 firmware using Android NCI API.
Run on device with root: adb shell "su -c 'python3 /data/local/tmp/test_via_nci_api.py'"

This script monitors NCI events and looks for Crypto1/MIFARE Classic tag discovery.
"""

import subprocess
import sys
import time
import re

def run_cmd(cmd, timeout=5):
    """Execute a command and return output."""
    try:
        result = subprocess.run(
            cmd, shell=True, capture_output=True, text=True, timeout=timeout
        )
        return result.stdout + result.stderr
    except subprocess.TimeoutExpired:
        return "TIMEOUT"
    except Exception as e:
        return f"ERROR: {e}"

def main():
    print("=== MIFARE Classic Test via S3NRN82 Firmware ===")
    print("Place a MIFARE Classic 1K card on the back of your Galaxy A10\n")
    
    # Check for nfc-discover
    output = run_cmd("nfc-discover", timeout=1)
    if "nfc-discover" in output.lower() or not output:
        print("[✓] nfc-discover available")
    else:
        print("[✗] nfc-discover not found")
    
    # Attempt to get tag list via NCI logcat
    print("\n=== Monitoring NCI Events ===")
    
    # Start logcat for NFC events
    if run_cmd("logcat", timeout=1) != "ERROR":
        print("Starting logcat for NFC events...")
        try:
            proc = subprocess.Popen(
                "logcat -b all -s NFCC",
                shell=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True
            )
            lines = []
            
            print("Waiting for tag discovery events (hold card near back)...")
            start_time = time.time()
            
            # Monitor for a short period
            while time.time() - start_time < 10:
                try:
                    line = proc.stdout.readline()
                    if line:
                        lines.append(line.strip())
                        timestamp = time.strftime("%H:%M:%S", time.localtime(time.time()))
                        print(f"   [{timestamp}] {line[:100]}")
                        
                        # Look for tag-related patterns
                        if any(pattern in line.lower() for pattern in 
                               ["tag", "discover", "uid", "type", "mifare", "crypto1"]):
                            print(f"   [!] Tag event detected: {line}")
                            
                except Exception as e:
                    pass
                
                time.sleep(0.05)
            
            # Stop logcat
            proc.terminate()
            proc.wait()
            
        except Exception as e:
            print(f"Error during NCI monitoring: {e}")
    
    # Check for nfc-discover command
    print("\n=== Attempting nfc-discover ===")
    if run_cmd("nfc-discover", timeout=1) != "ERROR":
        try:
            print("Running nfc-discover...")
            result = subprocess.run(
                ["nfc-discover"],
                capture_output=True,
                text=True,
                timeout=3
            )
            if result.stdout.strip():
                print(result.stdout)
            else:
                print("(no output)")
        except Exception as e:
            print(f"Error running nfc-discover: {e}")
    
    # Parse results
    print("\n=== RESULTS ===")
    tag_found = any("tag" in line.lower() or "discover" in line.lower() 
                   for line in lines)
    
    if tag_found:
        print("[✓] Tag detection events found - firmware appears to be working")
    else:
        print("[✗] No tag events detected")
    
    print("\n=== Expected if Crypto1 injection succeeded ===")
    print("  - Tag UID (4 bytes)")
    print("  - Type: MIFARE Classic 1K")
    print("  - Data blocks readable")
    
    print("\n=== If nothing appeared ===")
    print("  Possible reasons:")
    print("    1. State machine didn't trigger")
    print("    2. Card too far (>2cm)")
    print("    3. Wrong card type (e.g., DESFire, not Classic)")
    print("    4. NFC antenna misaligned")

if __name__ == "__main__":
    main()
