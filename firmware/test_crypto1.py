#!/usr/bin/env python3
"""
Reference Crypto-1 implementation matching crapto1 (Proxmark3).
Uses the interleaved (odd/even) state representation.
Validates the C firmware implementation.
"""

LF_POLY_ODD  = 0x29CE5C
LF_POLY_EVEN = 0x870804
MASK24 = 0xFFFFFF

def parity32(x):
    x &= 0xFFFFFFFF
    x ^= x >> 16
    x ^= x >> 8
    x ^= x >> 4
    x ^= x >> 2
    x ^= x >> 1
    return x & 1

def parity8(x):
    x ^= x >> 4
    x ^= x >> 2
    x ^= x >> 1
    return x & 1

def crypto1_filter(x):
    """
    Non-linear filter (crapto1-compatible, 5-stage).
    Input: odd half of LFSR (24 bits, low 20 used).
    Five 4-to-1 sub-lookups -> 5-bit index -> 5-to-1 combining lookup.
    """
    f  = (0xf22c0 >> (x       & 0xf)) & 16
    f |= (0x6c9c0 >> (x >> 4  & 0xf)) & 8
    f |= (0x3c8b0 >> (x >> 8  & 0xf)) & 4
    f |= (0x1b270 >> (x >> 12 & 0xf)) & 2
    f |= (0x0d938 >> (x >> 16 & 0xf)) & 1
    return (0xec57e80a >> f) & 1

class Crypto1:
    def __init__(self):
        self.odd = 0
        self.even = 0

    def copy(self):
        s = Crypto1()
        s.odd = self.odd
        s.even = self.even
        return s

    def __repr__(self):
        return f"Crypto1(odd=0x{self.odd:06X}, even=0x{self.even:06X})"


def crypto1_init(key_bytes):
    """Load 6-byte key into LFSR (crapto1 bit ordering)."""
    k = 0
    for b in key_bytes:
        k = (k << 8) | b

    state = Crypto1()
    for i in range(47, 0, -2):
        state.odd  = ((state.odd  << 1) | ((k >> ((i - 1) ^ 7)) & 1)) & MASK24
        state.even = ((state.even << 1) | ((k >> (i ^ 7)) & 1)) & MASK24
    return state


def crypto1_bit(state, in_bit, is_encrypted):
    """Clock LFSR once, return keystream XOR input."""
    ret = crypto1_filter(state.odd)

    feedin = ret & (1 if is_encrypted else 0)
    feedin ^= (1 if (in_bit & 1) else 0)
    feedin ^= LF_POLY_ODD & state.odd
    feedin ^= LF_POLY_EVEN & state.even

    state.even = ((state.even << 1) | parity32(feedin)) & MASK24

    # swap odd and even
    state.odd, state.even = state.even, state.odd

    return ret ^ (1 if (in_bit & 1) else 0)


def crypto1_feed(state, data32):
    """Feed 32 bits into LFSR (UID XOR nT during authentication)."""
    for i in range(31, -1, -1):
        crypto1_bit(state, (data32 >> i) & 1, 0)


def crypto1_byte(state, inp, is_encrypted):
    """Encrypt/decrypt one byte."""
    result = 0
    for i in range(8):
        result |= crypto1_bit(state, (inp >> i) & 1, is_encrypted) << i
    return result


def crypto1_word(state, inp, is_encrypted):
    """Encrypt/decrypt 32 bits."""
    result = 0
    for i in range(32):
        result |= crypto1_bit(state, (inp >> i) & 1, is_encrypted) << i
    return result


def crypto1_parity(state, byte_val):
    """Encrypted parity bit for a data byte."""
    return parity8(byte_val) ^ crypto1_filter(state.odd)


# ============ TESTS ============

def test_init():
    print("=== Test 1: Init with known keys ===")
    key = bytes([0xFF] * 6)
    state = crypto1_init(key)
    print(f"  FFFFFFFFFFFF: {state}")
    assert state.odd != 0 and state.even != 0, "FAIL: zero state"

    key = b"HEXACT"
    state = crypto1_init(key)
    print(f"  HEXACT:       {state}")
    assert state.odd != 0 and state.even != 0, "FAIL: zero state"
    print("  PASS")


def test_roundtrip():
    print("\n=== Test 2: Encrypt/Decrypt round-trip ===")
    key = bytes([0xFF] * 6)
    state = crypto1_init(key)
    crypto1_feed(state, 0xDEADBEEF ^ 0x01020304)

    state_enc = state.copy()
    state_dec = state.copy()

    plain = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88]
    cipher = []
    for b in plain:
        cipher.append(crypto1_byte(state_enc, b, 0))

    print(f"  plain:     {' '.join(f'{b:02X}' for b in plain)}")
    print(f"  cipher:    {' '.join(f'{b:02X}' for b in cipher)}")

    decrypted = []
    for c in cipher:
        decrypted.append(crypto1_byte(state_dec, c, 1))

    print(f"  decrypted: {' '.join(f'{b:02X}' for b in decrypted)}")
    assert plain == decrypted, f"FAIL: {plain} != {decrypted}"
    print("  PASS")


def test_different_keys():
    print("\n=== Test 3: Different keys -> different keystreams ===")
    s1 = crypto1_init(bytes([0xFF] * 6))
    crypto1_feed(s1, 0xDEADBEEF)
    s2 = crypto1_init(b"HEXACT")
    crypto1_feed(s2, 0xDEADBEEF)

    ks1 = [crypto1_byte(s1, 0, 0) for _ in range(8)]
    ks2 = [crypto1_byte(s2, 0, 0) for _ in range(8)]

    print(f"  key1: {' '.join(f'{b:02X}' for b in ks1)}")
    print(f"  key2: {' '.join(f'{b:02X}' for b in ks2)}")
    assert ks1 != ks2, "FAIL: identical keystreams"
    print("  PASS")


def test_filter_coverage():
    print("\n=== Test 4: Filter function coverage (20-bit input) ===")
    outputs = set()
    for x in range(1 << 20):
        outputs.add(crypto1_filter(x))
    assert outputs == {0, 1}, f"FAIL: filter outputs {outputs}"
    ones = sum(crypto1_filter(x) for x in range(1 << 20))
    ratio = ones / (1 << 20)
    print(f"  Filter balance: {ones}/{1 << 20} ones ({ratio:.6f})")
    assert 0.3 < ratio < 0.7, f"FAIL: filter too biased ({ratio})"
    print("  PASS")


def test_keystream_known_vectors():
    """
    Generate keystream vectors for C cross-validation.
    Uses specific key/UID/nT combo — C test must produce identical output.
    """
    print("\n=== Test 5: Keystream vectors for C validation ===")
    key = bytes([0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF])
    state = crypto1_init(key)
    print(f"  After init: {state}")

    crypto1_feed(state, 0x12345678)
    print(f"  After feed(0x12345678): {state}")

    ks = []
    for _ in range(16):
        ks.append(crypto1_byte(state, 0, 0))
    print(f"  Keystream (16 bytes, input=0):")
    print(f"    {' '.join(f'{b:02X}' for b in ks)}")
    print(f"  Final state: {state}")

    # Also test with HEXACT key and real UID
    key2 = b"HEXACT"
    state2 = crypto1_init(key2)
    uid_xor_nt = 0x846D0BC9 ^ 0xAAAAAAAA
    crypto1_feed(state2, uid_xor_nt)
    ks2 = []
    for _ in range(16):
        ks2.append(crypto1_byte(state2, 0, 0))
    print(f"\n  HEXACT key, UID=846D0BC9, nT=AAAAAAAA:")
    print(f"    {' '.join(f'{b:02X}' for b in ks2)}")
    print("  PASS (vectors generated)")


def test_parity():
    print("\n=== Test 6: Encrypted parity ===")
    state = crypto1_init(b"HEXACT")
    crypto1_feed(state, 0x846D0BC9 ^ 0xAAAAAAAA)

    for i in range(4):
        p = crypto1_parity(state, i)
        ks = crypto1_byte(state, 0, 0)
        print(f"  byte=0x{i:02X} enc_parity={p} ks=0x{ks:02X}")
    print("  PASS")


def test_crc_a():
    print("\n=== Test 7: CRC-A (ISO 14443-3A) ===")
    def crc_a(data):
        crc = 0x6363
        for b in data:
            ch = b ^ (crc & 0xFF)
            ch ^= (ch << 4) & 0xFF
            crc = ((crc >> 8) ^ (ch << 8) ^ (ch << 3) ^ (ch >> 4)) & 0xFFFF
        return crc

    crc = crc_a([0x08])
    print(f"  CRC-A(SAK=0x08) = 0x{crc:04X}")
    assert crc == 0xDDB6, f"FAIL: expected 0xDDB6, got 0x{crc:04X}"
    print("  PASS")


if __name__ == "__main__":
    failures = 0
    tests = [
        test_init, test_roundtrip, test_different_keys,
        test_filter_coverage, test_keystream_known_vectors,
        test_parity, test_crc_a
    ]
    for test in tests:
        try:
            test()
        except AssertionError as e:
            print(f"  FAIL: {e}")
            failures += 1
        except Exception as e:
            print(f"  ERROR: {e}")
            failures += 1

    print(f"\n{'=' * 40}")
    if failures:
        print(f"{failures} test(s) FAILED")
    else:
        print("All tests PASSED")
