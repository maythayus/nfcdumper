#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "crypto1.h"

static void print_state(const char *label, crypto1_state_t *s) {
    printf("  %s: odd=0x%06X even=0x%06X\n", label, s->odd, s->even);
}

static int test_roundtrip(void) {
    printf("=== Test 1: Encrypt/Decrypt round-trip ===\n");
    uint8_t key[6] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
    crypto1_state_t state_enc, state_dec;

    crypto1_init(&state_enc, key);
    print_state("after init", &state_enc);

    if (state_enc.odd != 0xFFFFFF || state_enc.even != 0xFFFFFF) {
        printf("  FAIL: expected odd=0xFFFFFF even=0xFFFFFF\n");
        return 1;
    }
    printf("  PASS: init state correct\n");

    crypto1_feed(&state_enc, 0xDEADBEEF ^ 0x01020304);
    print_state("after feed", &state_enc);

    state_dec = state_enc;

    uint8_t plain[8] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88};
    uint8_t cipher[8], decrypted[8];

    for (int i = 0; i < 8; i++)
        cipher[i] = crypto1_byte(&state_enc, plain[i], 0);

    printf("  cipher: ");
    for (int i = 0; i < 8; i++) printf("%02X ", cipher[i]);
    printf("\n");

    for (int i = 0; i < 8; i++)
        decrypted[i] = crypto1_byte(&state_dec, cipher[i], 1);

    if (memcmp(plain, decrypted, 8) != 0) {
        printf("  FAIL: round-trip mismatch!\n");
        return 1;
    }
    printf("  PASS: round-trip OK\n");
    return 0;
}

static int test_keystream_vectors(void) {
    printf("\n=== Test 2: Cross-validate with Python reference ===\n");
    uint8_t key[6] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
    crypto1_state_t state;

    crypto1_init(&state, key);
    print_state("after init", &state);

    crypto1_feed(&state, 0x12345678);
    print_state("after feed", &state);

    if (state.odd != 0xFF7C52 || state.even != 0xFF140A) {
        printf("  FAIL: expected odd=0xFF7C52 even=0xFF140A\n");
        return 1;
    }

    uint8_t expected[16] = {
        0x17, 0x97, 0x17, 0x24, 0x1E, 0x55, 0x72, 0x73,
        0xE9, 0x2C, 0x70, 0x8D, 0xE1, 0x03, 0xC4, 0x4C
    };
    uint8_t ks[16];
    for (int i = 0; i < 16; i++)
        ks[i] = crypto1_byte(&state, 0, 0);

    printf("  keystream: ");
    for (int i = 0; i < 16; i++) printf("%02X ", ks[i]);
    printf("\n");

    if (memcmp(ks, expected, 16) != 0) {
        printf("  FAIL: keystream mismatch with Python reference!\n");
        return 1;
    }
    printf("  PASS: keystream matches Python reference\n");
    return 0;
}

static int test_different_keys(void) {
    printf("\n=== Test 3: Different keys produce different keystreams ===\n");
    uint8_t key1[6] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
    uint8_t key2[6] = {0x48, 0x45, 0x58, 0x41, 0x43, 0x54};
    crypto1_state_t s1, s2;

    crypto1_init(&s1, key1);
    crypto1_init(&s2, key2);
    crypto1_feed(&s1, 0xDEADBEEF);
    crypto1_feed(&s2, 0xDEADBEEF);

    uint8_t ks1[8], ks2[8];
    for (int i = 0; i < 8; i++) {
        ks1[i] = crypto1_byte(&s1, 0, 0);
        ks2[i] = crypto1_byte(&s2, 0, 0);
    }

    printf("  key1: ");
    for (int i = 0; i < 8; i++) printf("%02X ", ks1[i]);
    printf("\n  key2: ");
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
    failures += test_keystream_vectors();
    failures += test_different_keys();
    printf("\n=== %d test(s) failed ===\n", failures);
    return failures;
}
