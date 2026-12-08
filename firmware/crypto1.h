#ifndef CRYPTO1_H
#define CRYPTO1_H

#include <stdint.h>

typedef struct {
    uint32_t odd;
    uint32_t even;
} crypto1_state_t;

void     crypto1_init(crypto1_state_t *state, const uint8_t key[6]);
void     crypto1_feed(crypto1_state_t *state, uint32_t data);
uint8_t  crypto1_bit(crypto1_state_t *state, uint8_t input, int is_encrypted);
uint8_t  crypto1_byte(crypto1_state_t *state, uint8_t input, int is_encrypted);
uint32_t crypto1_word(crypto1_state_t *state, uint32_t input, int is_encrypted);
uint8_t  crypto1_parity_bit(crypto1_state_t *state, uint8_t byte_val);

#endif /* CRYPTO1_H */
