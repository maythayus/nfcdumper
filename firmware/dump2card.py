#!/usr/bin/env python3
"""
Convert a Proxmark3 MIFARE Classic 1K dump (.eml or .json) to card_data.h
for the S3NRN82 emulation firmware.

Usage:
    python dump2card.py <dump.eml|dump.json> [output.h]

Supports:
    - .eml: 64 lines of 32 hex chars (Proxmark3 text dump)
    - .json: Proxmark3 JSON format {"blocks": {"0": "...", ...}}
"""

import sys
import json
import os


def parse_eml(path):
    """Parse .eml file: 64 lines, 32 hex chars each = 16 bytes per block."""
    blocks = []
    with open(path, 'r') as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            if len(line) != 32:
                raise ValueError(f"Bad line length {len(line)}: {line}")
            blocks.append(bytes.fromhex(line))
    if len(blocks) != 64:
        raise ValueError(f"Expected 64 blocks, got {len(blocks)}")
    return blocks


def parse_json(path):
    """Parse Proxmark3 JSON dump."""
    with open(path, 'r') as f:
        data = json.load(f)
    raw_blocks = data.get("blocks", {})
    blocks = []
    for i in range(64):
        hex_str = raw_blocks.get(str(i), "00" * 16)
        blocks.append(bytes.fromhex(hex_str))
    return blocks


def extract_card(blocks):
    """Extract UID, keys, and block data from 64 blocks."""
    # Block 0: UID = first 4 bytes, BCC = byte 4
    uid = blocks[0][0:4]
    bcc = blocks[0][4]

    # Verify BCC
    expected_bcc = uid[0] ^ uid[1] ^ uid[2] ^ uid[3]
    if bcc != expected_bcc:
        print(f"WARNING: BCC mismatch: stored=0x{bcc:02X}, "
              f"computed=0x{expected_bcc:02X}")

    # ATQA and SAK from block 0 manufacturer data
    # Standard MIFARE Classic 1K values
    atqa = 0x0004
    sak = 0x08

    # Extract keys from sector trailers (block 3, 7, 11, ..., 63)
    keys_a = []
    keys_b = []
    for sector in range(16):
        trailer_block = sector * 4 + 3
        trailer = blocks[trailer_block]
        key_a = trailer[0:6]
        key_b = trailer[10:16]
        keys_a.append(key_a)
        keys_b.append(key_b)

    return uid, bcc, atqa, sak, keys_a, keys_b, blocks


def format_bytes(data, indent=8):
    """Format bytes as C hex array."""
    parts = [f"0x{b:02X}" for b in data]
    prefix = " " * indent
    # Wrap at 8 values per line
    lines = []
    for i in range(0, len(parts), 8):
        lines.append(prefix + ", ".join(parts[i:i+8]))
    return ",\n".join(lines)


def generate_header(uid, bcc, atqa, sak, keys_a, keys_b, blocks, source):
    """Generate card_data.h content."""
    lines = []
    lines.append("#ifndef CARD_DATA_H")
    lines.append("#define CARD_DATA_H")
    lines.append("")
    lines.append('#include "mifare.h"')
    lines.append("")
    lines.append(f"/* Auto-generated from: {os.path.basename(source)} */")
    lines.append(f"/* UID: {uid.hex().upper()} */")
    lines.append("")
    lines.append("static const mf_card_t CARD = {")

    # UID
    uid_hex = ", ".join(f"0x{b:02X}" for b in uid)
    lines.append(f"    .uid = {{ {uid_hex} }},")
    lines.append(f"    .uid_bcc = 0x{bcc:02X},")
    lines.append(f"    .atqa = 0x{atqa:04X},")
    lines.append(f"    .sak  = 0x{sak:02X},")
    lines.append("")

    # Key A
    lines.append("    .key_a = {")
    for s in range(16):
        k = ", ".join(f"0x{b:02X}" for b in keys_a[s])
        ascii_repr = "".join(chr(b) if 32 <= b < 127 else "." for b in keys_a[s])
        lines.append(f"        {{ {k} }}, /* s{s:02d} \"{ascii_repr}\" */")
    lines.append("    },")
    lines.append("")

    # Key B
    lines.append("    .key_b = {")
    for s in range(16):
        k = ", ".join(f"0x{b:02X}" for b in keys_b[s])
        lines.append(f"        {{ {k} }}, /* s{s:02d} */")
    lines.append("    },")
    lines.append("")

    # Block data
    lines.append("    .blocks = {")
    for blk in range(64):
        sector = blk // 4
        blk_in_sec = blk % 4
        data = blocks[blk]
        hex_vals = ", ".join(f"0x{b:02X}" for b in data)

        label = ""
        if blk_in_sec == 0 and blk == 0:
            label = " /* manufacturer */"
        elif blk_in_sec == 3:
            label = f" /* s{sector:02d} trailer */"
        elif any(b != 0 for b in data):
            # Try to show ASCII for readable blocks
            ascii_part = "".join(chr(b) if 32 <= b < 127 else "." for b in data)
            if sum(1 for b in data if 32 <= b < 127) > 6:
                label = f' /* "{ascii_part}" */'

        lines.append(f"        [{blk:2d}] = {{ {hex_vals} }},{label}")
    lines.append("    },")

    lines.append("};")
    lines.append("")
    lines.append("#endif /* CARD_DATA_H */")
    lines.append("")

    return "\n".join(lines)


def main():
    if len(sys.argv) < 2:
        print(f"Usage: {sys.argv[0]} <dump.eml|dump.json> [output.h]")
        sys.exit(1)

    src = sys.argv[1]
    dst = sys.argv[2] if len(sys.argv) > 2 else "card_data.h"

    if src.endswith(".json"):
        blocks = parse_json(src)
    elif src.endswith(".eml"):
        blocks = parse_eml(src)
    else:
        print(f"Unknown format: {src} (use .eml or .json)")
        sys.exit(1)

    uid, bcc, atqa, sak, keys_a, keys_b, blocks = extract_card(blocks)

    print(f"UID:  {uid.hex().upper()}")
    print(f"BCC:  0x{bcc:02X}")
    print(f"ATQA: 0x{atqa:04X}  SAK: 0x{sak:02X}")
    for s in range(16):
        ka = keys_a[s].hex().upper()
        kb = keys_b[s].hex().upper()
        has_data = any(
            any(b != 0 for b in blocks[s*4 + j])
            for j in range(3)
        )
        marker = " <-- DATA" if has_data else ""
        print(f"  Sector {s:2d}: KeyA={ka}  KeyB={kb}{marker}")

    header = generate_header(uid, bcc, atqa, sak, keys_a, keys_b, blocks, src)

    with open(dst, 'w') as f:
        f.write(header)

    print(f"\nGenerated: {dst} ({len(header)} bytes)")


if __name__ == "__main__":
    main()
