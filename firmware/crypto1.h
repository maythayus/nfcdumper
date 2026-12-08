#ifndef CRYPTO1_H
#define CRYPTO1_H

#include <stdint.h>

void     crypto1_init(uint64_t *state, const uint8_t key[6]);
void     crypto1_feed_uid(uint64_t *state, uint32_t uid);
uint8_t  crypto1_bit(uint64_t *state, uint8_t input, int is_encrypted);
uint8_t  crypto1_byte(uint64_t *state, uint8_t input, int is_encrypted);
uint32_t crypto1_word(uint64_t *state, uint32_t input, int is_encrypted);
uint8_t  crypto1_parity_bit(uint64_t *state, uint8_t byte_val);

#endif /* CRYPTO1_H */
