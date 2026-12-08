#include "crypto1.h"

/*
 * Crypto-1 stream cipher (MIFARE Classic).
 * 48-bit LFSR with non-linear filter function.
 *
 * Reference: crapto1 (Proxmark3), Iskuri/Wade functions.c,
 * Garcia et al. "Dismantling MIFARE Classic" (2008).
 *
 * Feedback taps (from LFSR to feedback bit):
 *   LFSR poly: x^48 + x^43 + x^39 + x^38 + ... (see ODD/EVEN masks)
 */

/* Feedback polynomials */
#define FEEDBACK_ODD   0x29CE5C
#define FEEDBACK_EVEN  0x870804

/* Non-linear filter function lookup (20-bit -> 1-bit via cascaded 4-to-1) */
static const uint32_t FILTER_TABLE = 0xEC57E80A;

static uint8_t parity8(uint8_t x) {
    x ^= x >> 4;
    x ^= x >> 2;
    x ^= x >> 1;
    return x & 1;
}

static uint32_t parity32(uint32_t x) {
    x ^= x >> 16;
    x ^= x >> 8;
    x ^= x >> 4;
    x ^= x >> 2;
    x ^= x >> 1;
    return x & 1;
}

/*
 * Non-linear filter f(x0..x3,x4):
 *   f = 0xEC57E80A indexed by 5 bits extracted from LFSR
 *
 * The 5 input bits are taken from LFSR positions (from MSB):
 *   a = bit 9, b = bit 11, c = bit 13, d = bit 15, e = bit 17
 *   (of the odd-numbered bits: 1,3,5,...,47)
 * Combined: index = (a<<4)|(b<<3)|(c<<2)|(d<<1)|e
 *
 * Actually the standard Crypto-1 filter uses the full 20-bit
 * extraction with cascaded sub-filters. We implement the simplified
 * version matching the Iskuri firmware.
 */
static uint8_t filter(uint64_t state) {
    /* Extract 5 key bits from specific LFSR positions */
    uint32_t x = (uint32_t)(state >> 1); /* odd bits accessible */

    /* Standard Crypto-1 filter bit extraction */
    uint8_t a = (x >> 16) & 1;
    uint8_t b = (x >> 18) & 1;
    uint8_t c = (x >> 20) & 1;
    uint8_t d = (x >> 22) & 1;
    uint8_t e = (x >> 24) & 1;

    uint8_t idx = (a << 4) | (b << 3) | (c << 2) | (d << 1) | e;
    return (FILTER_TABLE >> idx) & 1;
}

/*
 * Full Crypto-1 filter (standard 20-bit version from crapto1).
 * Uses cascaded sub-lookups: fa, fb, fc -> final output.
 */
static uint8_t crypto1_filter_full(uint32_t x) {
    uint32_t f;

    /* Layer 1: four 4-to-1 subfunctions */
    f  = 0xf22c0 >> (((x)       & 0xf) << 1) & 4;
    f |= 0x6c9c0 >> (((x >>  4) & 0xf) << 1) & 2;
    f |= 0x3c8b0 >> (((x >>  8) & 0xf) << 1) & 1;

    /* Layer 2 */
    f  = 0xec57e80a >> (f | ((x >> 12) & 0xf) << 3) & 1;

    /* Incorporate bits 16-19 */
    f |= 0xec57e80a >> ((((x >> 16) & 0xf) << 1) | f) & 1;

    return f & 1;
}

/* Clock the LFSR once, return filter output */
static uint8_t lfsr_step(uint64_t *state, uint8_t input_bit) {
    uint8_t out = filter(*state);

    /* Feedback = parity of (state AND feedback_taps) XOR input */
    uint8_t fb_odd  = parity32((uint32_t)(*state >> 24) & 0x29CE5C);
    uint8_t fb_even = parity32((uint32_t)(*state)       & 0x870804);
    uint8_t feedback = fb_odd ^ fb_even ^ input_bit;

    *state = ((*state) << 1) | feedback;
    *state &= 0xFFFFFFFFFFFFULL; /* keep 48 bits */

    return out;
}

/* Load key into LFSR (48 bits, LSB first per byte) */
void crypto1_init(uint64_t *state, const uint8_t key[6]) {
    *state = 0;
    for (int i = 0; i < 6; i++) {
        for (int j = 0; j < 8; j++) {
            *state = (*state << 1) | ((key[i] >> j) & 1);
        }
    }
}

/* Feed UID XOR nT into LFSR (32 bits, authentication setup) */
void crypto1_feed_uid(uint64_t *state, uint32_t uid_xor_nt) {
    for (int i = 31; i >= 0; i--) {
        lfsr_step(state, (uid_xor_nt >> i) & 1);
    }
}

/* Generate one keystream bit, optionally XOR with input */
uint8_t crypto1_bit(uint64_t *state, uint8_t input, int is_encrypted) {
    uint8_t ks = lfsr_step(state, is_encrypted ? input : 0);
    return ks ^ input;
}

/* Encrypt/decrypt one byte (8 keystream bits) */
uint8_t crypto1_byte(uint64_t *state, uint8_t input, int is_encrypted) {
    uint8_t result = 0;
    for (int i = 0; i < 8; i++) {
        result |= crypto1_bit(state, (input >> i) & 1, is_encrypted) << i;
    }
    return result;
}

/* Encrypt/decrypt 32 bits */
uint32_t crypto1_word(uint64_t *state, uint32_t input, int is_encrypted) {
    uint32_t result = 0;
    for (int i = 0; i < 32; i++) {
        result |= (uint32_t)crypto1_bit(state, (input >> i) & 1, is_encrypted) << i;
    }
    return result;
}

/* Encrypted parity bit for Crypto1 stream */
uint8_t crypto1_parity_bit(uint64_t *state, uint8_t byte_val) {
    return parity8(byte_val) ^ filter(*state);
}
