#include "crypto1.h"

#define LF_POLY_ODD  0x29CE5C
#define LF_POLY_EVEN 0x870804
#define BIT(x, n)    (((x) >> (n)) & 1)
#define BEBIT(x, n)  BIT(x, (n) ^ 24)

static uint32_t parity32(uint32_t x) {
    x ^= x >> 16;
    x ^= x >> 8;
    x ^= x >> 4;
    x ^= x >> 2;
    x ^= x >> 1;
    return x & 1;
}

static uint8_t parity8(uint8_t x) {
    x ^= x >> 4;
    x ^= x >> 2;
    x ^= x >> 1;
    return x & 1;
}

static uint8_t filter(uint32_t x) {
    uint32_t f;
    f  = 0xf22c0 >> (x       & 0xf) & 16;
    f |= 0x6c9c0 >> (x >> 4  & 0xf) & 8;
    f |= 0x3c8b0 >> (x >> 8  & 0xf) & 4;
    f |= 0x1b270 >> (x >> 12 & 0xf) & 2;
    f |= 0x0d938 >> (x >> 16 & 0xf) & 1;
    return BIT(0xEC57E80A, f);
}

void crypto1_init(crypto1_state_t *state, const uint8_t key[6]) {
    state->odd = 0;
    state->even = 0;
    for (int i = 47; i > 0; i -= 2) {
        int oi = (i - 1) ^ 7;
        int ei = i ^ 7;
        state->odd  = state->odd  << 1 | ((key[5 - (oi >> 3)] >> (oi & 7)) & 1);
        state->even = state->even << 1 | ((key[5 - (ei >> 3)] >> (ei & 7)) & 1);
    }
}

void crypto1_feed(crypto1_state_t *state, uint32_t data) {
    for (int i = 0; i < 32; i++)
        crypto1_bit(state, BEBIT(data, i), 0);
}

uint8_t crypto1_bit(crypto1_state_t *state, uint8_t input, int is_encrypted) {
    uint8_t ret = filter(state->odd);
    uint32_t feedin = ret & (uint32_t)(!!is_encrypted);
    feedin ^= (uint32_t)(!!input);
    feedin ^= LF_POLY_ODD & state->odd;
    feedin ^= LF_POLY_EVEN & state->even;
    state->even = state->even << 1 | parity32(feedin);
    state->even &= 0xFFFFFF;

    uint32_t t = state->odd;
    state->odd = state->even;
    state->even = t;

    return ret ^ (input & 1);
}

uint8_t crypto1_byte(crypto1_state_t *state, uint8_t input, int is_encrypted) {
    uint8_t result = 0;
    for (int i = 0; i < 8; i++)
        result |= crypto1_bit(state, (input >> i) & 1, is_encrypted) << i;
    return result;
}

uint32_t crypto1_word(crypto1_state_t *state, uint32_t input, int is_encrypted) {
    uint32_t result = 0;
    for (int i = 0; i < 32; i++)
        result |= (uint32_t)crypto1_bit(state, BEBIT(input, i), is_encrypted) << (i ^ 24);
    return result;
}

uint8_t crypto1_parity_bit(crypto1_state_t *state, uint8_t byte_val) {
    return parity8(byte_val) ^ filter(state->odd);
}
