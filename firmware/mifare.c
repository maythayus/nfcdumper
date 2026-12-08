#include "mifare.h"
#include "crypto1.h"

static void *my_memcpy(void *dst, const void *src, unsigned int n) {
    unsigned char *d = dst;
    const unsigned char *s = src;
    while (n--) *d++ = *s++;
    return dst;
}

static void *my_memset(void *dst, int c, unsigned int n) {
    unsigned char *d = dst;
    while (n--) *d++ = (unsigned char)c;
    return dst;
}

static const mf_card_t *g_card;
static mf_state_t g_state;
static crypto1_state_t g_crypto;
static int        g_authed;
static uint8_t    g_authed_sector;
static uint32_t   g_prng_state;
static uint32_t   g_nT;

static uint32_t swap32(uint32_t x) {
    return ((x & 0xFF) << 24) | ((x & 0xFF00) << 8) |
           ((x >> 8) & 0xFF00) | ((x >> 24) & 0xFF);
}

static uint32_t prng_successor(uint32_t x, uint32_t n) {
    x = swap32(x);
    while (n--)
        x = (x >> 1) | (((x >> 16) ^ (x >> 18) ^ (x >> 19) ^ (x >> 21)) << 31);
    return swap32(x);
}

/* CRC-A (ISO 14443-3A) */
static uint16_t crc_a(const uint8_t *data, int len) {
    uint16_t crc = 0x6363;
    for (int i = 0; i < len; i++) {
        uint8_t ch = data[i] ^ (uint8_t)(crc & 0xFF);
        ch ^= (ch << 4);
        crc = (crc >> 8) ^ ((uint16_t)ch << 8) ^ ((uint16_t)ch << 3) ^ ((uint16_t)ch >> 4);
    }
    return crc;
}



void mf_init(const mf_card_t *card) {
    g_card = card;
    g_state = ST_IDLE;
    g_authed = 0;
    g_authed_sector = 0;
    g_prng_state = 0x01020304;
    g_nT = 0;
}

/*
 * Build encrypted response with parity.
 * resp[] = plaintext data, overwritten with ciphertext.
 * resp_parity[] = encrypted parity bits (1 bit per byte, packed).
 */
static void encrypt_response(uint8_t *resp, uint8_t *resp_parity, int len) {
    for (int i = 0; i < len; i++) {
        resp_parity[i] = crypto1_parity_bit(&g_crypto, resp[i]);
        resp[i] = crypto1_byte(&g_crypto, resp[i], 0);
    }
}

/*
 * Decrypt incoming command bytes.
 */
static void decrypt_command(uint8_t *cmd, int len) {
    for (int i = 0; i < len; i++) {
        cmd[i] = crypto1_byte(&g_crypto, cmd[i], 1);
    }
}

/*
 * Process one reader command. Returns response length in bytes.
 * cmd/cmd_len = received command (may be encrypted if authed).
 * resp = response buffer (at least 20 bytes).
 * resp_parity = parity buffer (1 byte per response byte).
 */
int mf_process(const uint8_t *cmd_in, int cmd_len, uint8_t *resp, uint8_t *resp_parity) {
    uint8_t cmd[32];
    if (cmd_len > (int)sizeof(cmd)) cmd_len = sizeof(cmd);
    my_memcpy(cmd, cmd_in, cmd_len);

    my_memset(resp_parity, 0, 20);

    /* Short frames (7 bits): REQA/WUPA */
    if (cmd_len == 1 && (cmd[0] == MF_CMD_REQA || cmd[0] == MF_CMD_WUPA)) {
        if (cmd[0] == MF_CMD_WUPA || g_state == ST_IDLE) {
            g_state = ST_READY;
            g_authed = 0;
            /* ATQA: 2 bytes, little-endian */
            resp[0] = g_card->atqa & 0xFF;
            resp[1] = (g_card->atqa >> 8) & 0xFF;
            return -2; /* negative = short frame (no parity, special TX) */
        }
        return 0; /* HALT state, ignore REQA */
    }

    /* Anticollision / Select */
    if (cmd_len >= 2 && cmd[0] == MF_CMD_SEL1) {
        if (cmd[1] == 0x20 && cmd_len == 2) {
            /* Anticollision: respond with UID + BCC */
            resp[0] = g_card->uid[0];
            resp[1] = g_card->uid[1];
            resp[2] = g_card->uid[2];
            resp[3] = g_card->uid[3];
            resp[4] = g_card->uid_bcc;
            return 5;
        }
        if (cmd[1] == 0x70 && cmd_len >= 7) {
            /* Select: check UID match, respond with SAK + CRC */
            if (cmd[2] == g_card->uid[0] && cmd[3] == g_card->uid[1] &&
                cmd[4] == g_card->uid[2] && cmd[5] == g_card->uid[3]) {
                g_state = ST_ACTIVE;
                resp[0] = g_card->sak;
                uint16_t crc = crc_a(resp, 1);
                resp[1] = crc & 0xFF;
                resp[2] = (crc >> 8) & 0xFF;
                return 3;
            }
            return 0; /* UID mismatch */
        }
    }

    /* AUTH (0x60 = Key A, 0x61 = Key B) — Phase 1: card sends nT */
    if (cmd_len >= 2 && (cmd[0] == MF_CMD_AUTH_A || cmd[0] == MF_CMD_AUTH_B)) {
        uint8_t block = cmd[1];
        uint8_t sector = block / MF_BLOCKS_PER_SEC;
        if (sector >= MF_NUM_SECTORS) return 0;

        const uint8_t *key = (cmd[0] == MF_CMD_AUTH_A)
            ? g_card->key_a[sector]
            : g_card->key_b[sector];

        g_nT = g_prng_state;
        g_prng_state = prng_successor(g_prng_state, 32);

        crypto1_init(&g_crypto, key);

        uint32_t uid32 = ((uint32_t)g_card->uid[0] << 24)
                       | ((uint32_t)g_card->uid[1] << 16)
                       | ((uint32_t)g_card->uid[2] << 8)
                       | ((uint32_t)g_card->uid[3]);
        crypto1_feed(&g_crypto, uid32 ^ g_nT);

        resp[0] = (g_nT >> 24) & 0xFF;
        resp[1] = (g_nT >> 16) & 0xFF;
        resp[2] = (g_nT >>  8) & 0xFF;
        resp[3] = (g_nT >>  0) & 0xFF;

        g_authed_sector = sector;
        g_state = ST_AUTH_WAIT;
        g_authed = 0;

        return 4;
    }

    /* AUTH Phase 2: reader sends {nR}{aR} encrypted (8 bytes) */
    if (g_state == ST_AUTH_WAIT && cmd_len >= 8) {
        uint32_t nr_enc = ((uint32_t)cmd[0] << 24) | ((uint32_t)cmd[1] << 16)
                        | ((uint32_t)cmd[2] << 8)  | cmd[3];
        uint32_t ar_enc = ((uint32_t)cmd[4] << 24) | ((uint32_t)cmd[5] << 16)
                        | ((uint32_t)cmd[6] << 8)  | cmd[7];

        crypto1_word(&g_crypto, nr_enc, 1);
        uint32_t aR = crypto1_word(&g_crypto, ar_enc, 1);

        uint32_t expected_aR = prng_successor(g_nT, 64);
        if (aR != expected_aR) {
            g_state = ST_IDLE;
            g_authed = 0;
            return 0;
        }

        uint32_t aT = prng_successor(g_nT, 96);
        uint32_t aT_enc = crypto1_word(&g_crypto, aT, 0);

        resp[0] = (aT_enc >> 24) & 0xFF;
        resp[1] = (aT_enc >> 16) & 0xFF;
        resp[2] = (aT_enc >>  8) & 0xFF;
        resp[3] = (aT_enc >>  0) & 0xFF;

        g_state = ST_AUTHED;
        g_authed = 1;

        return 4;
    }

    /* ---- Encrypted commands (after auth) ---- */
    if (g_authed && g_state == ST_AUTHED) {
        decrypt_command(cmd, cmd_len);

        /* READ (0x30) */
        if (cmd[0] == MF_CMD_READ && cmd_len >= 4) {
            uint8_t block = cmd[1];
            if (block >= MF_TOTAL_BLOCKS) {
                /* NAK */
                resp[0] = 0x00;
                encrypt_response(resp, resp_parity, 1);
                return 1;
            }
            /* 16 data bytes + 2 CRC */
            my_memcpy(resp, g_card->blocks[block], MF_BLOCK_SIZE);
            uint16_t crc = crc_a(resp, MF_BLOCK_SIZE);
            resp[16] = crc & 0xFF;
            resp[17] = (crc >> 8) & 0xFF;
            encrypt_response(resp, resp_parity, 18);
            return 18;
        }

        /* WRITE (0xA0) — phase 1: ACK */
        if (cmd[0] == MF_CMD_WRITE && cmd_len >= 4) {
            uint8_t block = cmd[1];
            if (block >= MF_TOTAL_BLOCKS) {
                resp[0] = 0x00; /* NAK */
                encrypt_response(resp, resp_parity, 1);
                return 1;
            }
            /* ACK = 0x0A (4 bits) */
            resp[0] = 0x0A;
            encrypt_response(resp, resp_parity, 1);
            return -1; /* negative = 4-bit ACK */
        }

        /* HALT */
        if (cmd[0] == MF_CMD_HALT && cmd_len >= 4) {
            g_state = ST_HALT;
            g_authed = 0;
            return 0; /* no response to HALT */
        }
    }

    return 0; /* unknown or invalid */
}
