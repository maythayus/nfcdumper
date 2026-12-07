#!/bin/bash
# Complete NFC Badge Dumper Project Setup
# Compatible: All Android (API 21+), Samsung, with/without root

set -e

echo "=== NFC Badge Dumper Project Setup ==="

# Create project structure
PROJECT_ROOT="/home/maythayus/Work/nfc_backup"
mkdir -p "$PROJECT_ROOT/android/app/src/main/java/com/nfcdumper"
mkdir -p "$PROJECT_ROOT/android/app/src/main/res/{layout,values,drawable,mipmap-hdpi,mipmap-mdpi}"
mkdir -p "$PROJECT_ROOT/tools"
mkdir -p "$PROJECT_ROOT/firmware"

# Initialize git repo for GitHub
cd "$PROJECT_ROOT"
git init
git config user.email "you@example.com"
git config user.name "NFC Badge Dumper"

echo "[✓] Project structure created"
