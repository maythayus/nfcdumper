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
    """Feed 32 bits into LFSR (UID XOR nT during authentication). BEBIT ordering."""
    for i in range(32):
        crypto1_bit(state, (data32 >> (i ^ 24)) & 1, 0)


def crypto1_byte(state, inp, is_encrypted):
    """Encrypt/decrypt one byte."""
    result = 0
    for i in range(8):
        result |= crypto1_bit(state, (inp >> i) & 1, is_encrypted) << i
    return result


def crypto1_word(state, inp, is_encrypted):
    """Encrypt/decrypt 32 bits. BEBIT ordering (Proxmark3 compatible)."""
    result = 0
    for i in range(32):
        result |= crypto1_bit(state, (inp >> (i ^ 24)) & 1, is_encrypted) << (i ^ 24)
    return result


def crypto1_parity(state, byte_val):
    """Encrypted parity bit for a data byte."""
    return parity8(byte_val) ^ crypto1_filter(state.odd)


def swap32(x):
    return (((x & 0xFF) << 24) | ((x & 0xFF00) << 8) |
            ((x >> 8) & 0xFF00) | ((x >> 24) & 0xFF))

def prng_successor(x, n):
    """MIFARE Classic PRNG (32-bit LFSR). Matches Proxmark3 crapto1."""
    x = swap32(x)
    for _ in range(n):
        x = ((x >> 1) | (((x >> 16) ^ (x >> 18) ^ (x >> 19) ^ (x >> 21)) << 31)) & 0xFFFFFFFF
    return swap32(x)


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


def test_prng():
    print("\n=== Test 8: MIFARE Classic PRNG ===")
    nT = 0x01020304
    s1 = prng_successor(nT, 1)
    s64 = prng_successor(nT, 64)
    s96 = prng_successor(nT, 96)
    print(f"  nT          = 0x{nT:08X}")
    print(f"  suc1(nT)    = 0x{s1:08X}")
    print(f"  suc64(nT)   = 0x{s64:08X}")
    print(f"  suc96(nT)   = 0x{s96:08X}")
    assert s64 != nT, "FAIL: suc64 == nT"
    assert s96 != s64, "FAIL: suc96 == suc64"
    assert prng_successor(nT, 64) == prng_successor(prng_successor(nT, 32), 32), \
        "FAIL: suc(64) != suc(suc(32),32)"
    print("  PASS")


def test_auth_protocol():
    """
    Full MIFARE Classic 3-pass auth handshake.
    Simulates card and reader sides independently.
    """
    print("\n=== Test 9: Authentication protocol (3-pass) ===")
    key = bytes([0xFF] * 6)
    uid = 0x846D0BC9
    nT = 0x01020304

    # --- Card side: init and feed ---
    card = crypto1_init(key)
    crypto1_feed(card, uid ^ nT)

    # --- Reader side: init and feed (must match) ---
    reader = crypto1_init(key)
    crypto1_feed(reader, uid ^ nT)

    # Reader picks nR, computes aR = suc64(nT)
    nR = 0xDEADBEEF
    aR = prng_successor(nT, 64)
    print(f"  nT = 0x{nT:08X}, nR = 0x{nR:08X}")
    print(f"  aR = suc64(nT) = 0x{aR:08X}")

    # Reader encrypts {nR}{aR}
    nr_enc = crypto1_word(reader, nR, 0)
    ar_enc = crypto1_word(reader, aR, 0)
    print(f"  {{nR}}_enc = 0x{nr_enc:08X}, {{aR}}_enc = 0x{ar_enc:08X}")

    # Card decrypts {nR}{aR}
    nR_dec = crypto1_word(card, nr_enc, 1)
    aR_dec = crypto1_word(card, ar_enc, 1)
    print(f"  nR_dec = 0x{nR_dec:08X}, aR_dec = 0x{aR_dec:08X}")

    assert nR_dec == nR, f"FAIL: nR mismatch 0x{nR_dec:08X} != 0x{nR:08X}"
    assert aR_dec == aR, f"FAIL: aR mismatch 0x{aR_dec:08X} != 0x{aR:08X}"

    # Card verifies and sends {aT}
    aT = prng_successor(nT, 96)
    aT_enc = crypto1_word(card, aT, 0)
    print(f"  aT = suc96(nT) = 0x{aT:08X}, {{aT}}_enc = 0x{aT_enc:08X}")

    # Reader decrypts {aT} and verifies
    aT_dec = crypto1_word(reader, aT_enc, 1)
    print(f"  aT_dec = 0x{aT_dec:08X}")
    assert aT_dec == aT, f"FAIL: aT mismatch 0x{aT_dec:08X} != 0x{aT:08X}"

    # Post-auth: both sides should produce identical keystream
    card_ks = [crypto1_byte(card, 0, 0) for _ in range(8)]
    reader_ks = [crypto1_byte(reader, 0, 0) for _ in range(8)]
    print(f"  Card   keystream: {' '.join(f'{b:02X}' for b in card_ks)}")
    print(f"  Reader keystream: {' '.join(f'{b:02X}' for b in reader_ks)}")
    assert card_ks == reader_ks, "FAIL: post-auth keystream mismatch"
    print("  PASS")


if __name__ == "__main__":
    failures = 0
    tests = [
        test_init, test_roundtrip, test_different_keys,
        test_filter_coverage, test_keystream_known_vectors,
        test_parity, test_crc_a, test_prng, test_auth_protocol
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
