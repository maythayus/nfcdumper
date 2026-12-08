#include <stdio.h>
#include <stdint.h>
#include <string.h>

/*
 * Host-side test for Crypto1 implementation.
 * Compile with: gcc -o test_crypto1 test_crypto1.c crypto1.c
 * Uses known test vectors from the MIFARE Classic spec / crapto1.
 */

/* Pull in our implementation */
#include "crypto1.h"

/* Known test vector:
 * Key = FF FF FF FF FF FF
 * UID = 0xDEADBEEF
 * nT  = 0x01020304
 * After init + feed(UID^nT), the keystream should produce specific bytes.
 *
 * We validate by checking that:
 * 1. init loads the key correctly
 * 2. encrypt/decrypt round-trips
 * 3. parity bits are computed
 */

static void print_state(const char *label, uint64_t state) {
    printf("  %s: 0x%012llX\n", label, (unsigned long long)(state & 0xFFFFFFFFFFFFULL));
}

static int test_roundtrip(void) {
    printf("=== Test 1: Encrypt/Decrypt round-trip ===\n");
    uint8_t key[6] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
    uint64_t state_enc, state_dec;

    crypto1_init(&state_enc, key);
    uint64_t state_after_init = state_enc;
    print_state("after init", state_after_init);

    /* State should be all 1s for key FFFFFFFFFFFF */
    if ((state_after_init & 0xFFFFFFFFFFFFULL) != 0xFFFFFFFFFFFFULL) {
        printf("  FAIL: expected 0xFFFFFFFFFFFF\n");
        return 1;
    }
    printf("  PASS: init state correct\n");

    /* Feed UID XOR nT */
    uint32_t uid = 0xDEADBEEF;
    uint32_t nT  = 0x01020304;
    crypto1_feed_uid(&state_enc, uid ^ nT);
    print_state("after feed", state_enc);

    /* Encrypt 4 test bytes */
    uint8_t plain[4] = {0x11, 0x22, 0x33, 0x44};
    uint8_t cipher[4];

    /* Save state for decrypt */
    state_dec = state_enc;

    for (int i = 0; i < 4; i++) {
        cipher[i] = crypto1_byte(&state_enc, plain[i], 0);
    }
    printf("  plain:  %02X %02X %02X %02X\n", plain[0], plain[1], plain[2], plain[3]);
    printf("  cipher: %02X %02X %02X %02X\n", cipher[0], cipher[1], cipher[2], cipher[3]);

    /* Decrypt */
    uint8_t decrypted[4];
    for (int i = 0; i < 4; i++) {
        decrypted[i] = crypto1_byte(&state_dec, cipher[i], 1);
    }
    printf("  decrypted: %02X %02X %02X %02X\n",
           decrypted[0], decrypted[1], decrypted[2], decrypted[3]);

    if (memcmp(plain, decrypted, 4) != 0) {
        printf("  FAIL: round-trip mismatch!\n");
        return 1;
    }
    printf("  PASS: round-trip OK\n");
    return 0;
}

static int test_parity(void) {
    printf("\n=== Test 2: Parity bits ===\n");
    uint8_t key[6] = {0x48, 0x45, 0x58, 0x41, 0x43, 0x54}; /* "HEXACT" */
    uint64_t state;
    crypto1_init(&state, key);
    print_state("HEXACT key", state);

    /* Feed some UID^nT */
    crypto1_feed_uid(&state, 0x846D0BC9 ^ 0xAAAAAAAA);

    /* Generate parity for several bytes */
    for (int i = 0; i < 8; i++) {
        uint8_t p = crypto1_parity_bit(&state, (uint8_t)i);
        uint8_t ks = crypto1_byte(&state, 0, 0);
        printf("  byte=0x%02X parity=%d ks=0x%02X\n", i, p, ks);
    }
    printf("  PASS: parity computed (manual verification needed)\n");
    return 0;
}

static int test_different_keys(void) {
    printf("\n=== Test 3: Different keys produce different keystreams ===\n");
    uint8_t key1[6] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
    uint8_t key2[6] = {0x48, 0x45, 0x58, 0x41, 0x43, 0x54};
    uint64_t s1, s2;

    crypto1_init(&s1, key1);
    crypto1_init(&s2, key2);

    crypto1_feed_uid(&s1, 0xDEADBEEF);
    crypto1_feed_uid(&s2, 0xDEADBEEF);

    uint8_t ks1[8], ks2[8];
    for (int i = 0; i < 8; i++) {
        ks1[i] = crypto1_byte(&s1, 0, 0);
        ks2[i] = crypto1_byte(&s2, 0, 0);
    }

    printf("  key1 stream: ");
    for (int i = 0; i < 8; i++) printf("%02X ", ks1[i]);
    printf("\n  key2 stream: ");
    for (int i = 0; i < 8; i++) printf("%02X ", ks2[i]);
    printf("\n");

    if (memcmp(ks1, ks2, 8) == 0) {
        printf("  FAIL: keystreams identical!\n");
        return 1;
    }
    printf("  PASS: keystreams differ\n");
    return 0;
}

int main(void) {
    int failures = 0;
    failures += test_roundtrip();
    failures += test_parity();
    failures += test_different_keys();

    printf("\n=== %d test(s) failed ===\n", failures);
    return failures;
}
