#ifndef MIFARE_H
#define MIFARE_H

#include <stdint.h>

/* MIFARE Classic commands */
#define MF_CMD_REQA       0x26
#define MF_CMD_WUPA       0x52
#define MF_CMD_HALT       0x50
#define MF_CMD_SEL1       0x93  /* Cascade level 1 */
#define MF_CMD_SEL2       0x95  /* Cascade level 2 (if needed) */
#define MF_CMD_AUTH_A     0x60
#define MF_CMD_AUTH_B     0x61
#define MF_CMD_READ       0x30
#define MF_CMD_WRITE      0xA0

/* Card states */
typedef enum {
    ST_IDLE = 0,
    ST_READY,
    ST_ACTIVE,
    ST_AUTH_WAIT,
    ST_AUTHED,
    ST_HALT
} mf_state_t;

/* Card data: 1K = 16 sectors x 4 blocks x 16 bytes = 1024 bytes */
#define MF_NUM_SECTORS    16
#define MF_BLOCKS_PER_SEC 4
#define MF_BLOCK_SIZE     16
#define MF_TOTAL_BLOCKS   (MF_NUM_SECTORS * MF_BLOCKS_PER_SEC)

typedef struct {
    uint8_t  uid[4];
    uint8_t  uid_bcc;        /* UID check byte (XOR of uid[0..3]) */
    uint16_t atqa;           /* 0x0004 for Classic 1K */
    uint8_t  sak;            /* 0x08 for Classic 1K */
    uint8_t  key_a[MF_NUM_SECTORS][6];
    uint8_t  key_b[MF_NUM_SECTORS][6];
    uint8_t  blocks[MF_TOTAL_BLOCKS][MF_BLOCK_SIZE];
} mf_card_t;

/* Initialize the card emulation state machine */
void mf_init(const mf_card_t *card);

/* Process one command from the reader, returns response length or 0 */
int mf_process(const uint8_t *cmd, int cmd_len, uint8_t *resp, uint8_t *resp_parity);

#endif /* MIFARE_H */
