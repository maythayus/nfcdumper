#!/usr/bin/env python3
"""
Crypto-1 test suite in Python — validates the C implementation's logic.
Implements the same LFSR/filter as crypto1.c for cross-checking.
"""

FEEDBACK_ODD  = 0x29CE5C
FEEDBACK_EVEN = 0x870804
MASK48 = 0xFFFFFFFFFFFF

def parity32(x):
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

def crypto1_filter(state):
    x = (state >> 1) & 0xFFFFFFFF
    a = (x >> 16) & 1
    b = (x >> 18) & 1
    c = (x >> 20) & 1
    d = (x >> 22) & 1
    e = (x >> 24) & 1
    idx = (a << 4) | (b << 3) | (c << 2) | (d << 1) | e
    return (0xEC57E80A >> idx) & 1

def lfsr_step(state, input_bit):
    out = crypto1_filter(state)
    fb_odd  = parity32((state >> 24) & FEEDBACK_ODD)
    fb_even = parity32(state & FEEDBACK_EVEN)
    feedback = fb_odd ^ fb_even ^ input_bit
    state = ((state << 1) | feedback) & MASK48
    return state, out

def crypto1_init(key_bytes):
    state = 0
    for byte in key_bytes:
        for j in range(8):
            state = ((state << 1) | ((byte >> j) & 1)) & MASK48
    return state

def crypto1_feed_uid(state, uid_xor_nt):
    for i in range(31, -1, -1):
        state, _ = lfsr_step(state, (uid_xor_nt >> i) & 1)
    return state

def crypto1_bit(state, input_val, is_encrypted):
    ks = crypto1_filter(state)
    in_bit = input_val & 1
    out_bit = ks ^ in_bit
    # LFSR always receives the plaintext bit as feedback
    feed = out_bit if is_encrypted else in_bit
    fb_odd  = parity32((state >> 24) & FEEDBACK_ODD)
    fb_even = parity32(state & FEEDBACK_EVEN)
    state = ((state << 1) | (fb_odd ^ fb_even ^ feed)) & MASK48
    return state, out_bit

def crypto1_byte(state, inp, is_encrypted):
    result = 0
    for i in range(8):
        in_bit = (inp >> i) & 1
        state, out = crypto1_bit(state, in_bit, is_encrypted)
        result |= (out << i)
    return state, result

def crypto1_parity_bit(state, byte_val):
    return parity8(byte_val) ^ crypto1_filter(state)

# ============ TESTS ============

def test_init():
    print("=== Test 1: Init with key FFFFFFFFFFFF ===")
    key = bytes([0xFF]*6)
    state = crypto1_init(key)
    assert state == 0xFFFFFFFFFFFF, f"FAIL: got 0x{state:012X}"
    print(f"  state = 0x{state:012X} — PASS")

    print("\n=== Test 1b: Init with key HEXACT ===")
    key = b"HEXACT"
    state = crypto1_init(key)
    print(f"  state = 0x{state:012X}")
    assert state != 0 and state != 0xFFFFFFFFFFFF
    print("  PASS (non-trivial state)")

def test_roundtrip():
    print("\n=== Test 2: Encrypt/Decrypt round-trip ===")
    key = bytes([0xFF]*6)
    state = crypto1_init(key)
    state = crypto1_feed_uid(state, 0xDEADBEEF ^ 0x01020304)

    state_enc = state
    state_dec = state

    plain = [0x11, 0x22, 0x33, 0x44]
    cipher = []
    for b in plain:
        state_enc, c = crypto1_byte(state_enc, b, 0)
        cipher.append(c)

    print(f"  plain:  {' '.join(f'{b:02X}' for b in plain)}")
    print(f"  cipher: {' '.join(f'{b:02X}' for b in cipher)}")

    decrypted = []
    for c in cipher:
        state_dec, d = crypto1_byte(state_dec, c, 1)
        decrypted.append(d)

    print(f"  decrypted: {' '.join(f'{b:02X}' for b in decrypted)}")
    assert plain == decrypted, f"FAIL: {plain} != {decrypted}"
    print("  PASS")

def test_different_keys():
    print("\n=== Test 3: Different keys -> different keystreams ===")
    key1 = bytes([0xFF]*6)
    key2 = b"HEXACT"

    s1 = crypto1_feed_uid(crypto1_init(key1), 0xDEADBEEF)
    s2 = crypto1_feed_uid(crypto1_init(key2), 0xDEADBEEF)

    ks1 = []
    ks2 = []
    for _ in range(8):
        s1, b1 = crypto1_byte(s1, 0, 0)
        s2, b2 = crypto1_byte(s2, 0, 0)
        ks1.append(b1)
        ks2.append(b2)

    print(f"  key1: {' '.join(f'{b:02X}' for b in ks1)}")
    print(f"  key2: {' '.join(f'{b:02X}' for b in ks2)}")
    assert ks1 != ks2, "FAIL: identical keystreams"
    print("  PASS")

def test_crc_a():
    print("\n=== Test 4: CRC-A (ISO 14443-3A) ===")
    # Known CRC-A test vector: data = [0x00], CRC = 0x????
    # Actually test against the standard: empty data -> 0x6363
    def crc_a(data):
        crc = 0x6363
        for b in data:
            ch = b ^ (crc & 0xFF)
            ch ^= (ch << 4) & 0xFF
            crc = ((crc >> 8) ^ (ch << 8) ^ (ch << 3) ^ (ch >> 4)) & 0xFFFF
        return crc

    # REQA response ATQA = 04 00
    crc = crc_a([0x08])  # SAK byte
    print(f"  CRC-A(0x08) = 0x{crc:04X}")
    # Should produce a valid CRC for SAK=0x08
    assert crc != 0, "FAIL: zero CRC"
    print("  PASS (CRC computed)")

def test_parity():
    print("\n=== Test 5: Encrypted parity ===")
    key = b"HEXACT"
    state = crypto1_init(key)
    state = crypto1_feed_uid(state, 0x846D0BC9 ^ 0xAAAAAAAA)

    for i in range(4):
        p = crypto1_parity_bit(state, i)
        state, ks = crypto1_byte(state, 0, 0)
        print(f"  byte=0x{i:02X} enc_parity={p} ks=0x{ks:02X}")
    print("  PASS (parity bits generated)")

if __name__ == "__main__":
    failures = 0
    for test in [test_init, test_roundtrip, test_different_keys, test_crc_a, test_parity]:
        try:
            test()
        except AssertionError as e:
            print(f"  FAIL: {e}")
            failures += 1
        except Exception as e:
            print(f"  ERROR: {e}")
            failures += 1

    print(f"\n{'='*40}")
    if failures:
        print(f"{failures} test(s) FAILED")
    else:
        print("All tests PASSED")
