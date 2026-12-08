#ifndef RF_H
#define RF_H

#include <stdint.h>

/*
 * Samsung S3NRN82 NFC controller — RF register map.
 * Reconstructed from Iskuri/Wade (BH USA 2020) register mapping
 * documented in REVERSE_NOTES.md. Base = 0x40020000.
 */

#define RF_BASE         0x40020000

/* Parity control: bit 14 (0x4000) enables manual parity */
#define RF_PARITY_CTRL  (*(volatile uint32_t *)(RF_BASE + 0x04))
#define RF_PARITY_BIT   0x4000

/* Bit-length of next transmission */
#define RF_BIT_LEN      (*(volatile uint32_t *)(RF_BASE + 0x08))

/* Transmission mode */
#define RF_TX_MODE      (*(volatile uint32_t *)(RF_BASE + 0x0C))
#define RF_TX_MODE_PARITY  0x01000000

/* Transmission trigger */
#define RF_TX_TRIGGER   (*(volatile uint32_t *)(RF_BASE + 0x10))
#define RF_TX_NORMAL    0x80003
#define RF_TX_SHORT     0x80001  /* 4-bit response (ATQA) */

/* Reset / clear flags before TX */
#define RF_CLEAR_A      (*(volatile uint32_t *)(RF_BASE + 0x30))
#define RF_CLEAR_B      (*(volatile uint32_t *)(RF_BASE + 0xA4))

/* Card identity registers */
#define RF_UID          (*(volatile uint32_t *)(RF_BASE + 0x34))
#define RF_ATQA         (*(volatile uint32_t *)(RF_BASE + 0x3C))
#define RF_SAK          (*(volatile uint32_t *)(RF_BASE + 0x40))

/* RX command length (from reader, in bits) */
#define RF_RX_LEN       (*(volatile uint32_t *)(RF_BASE + 0x48))

/* TX buffer (our response to reader) */
#define RF_TX_BUF       ((volatile uint8_t *)(RF_BASE + 0x100))

/* RX buffer (command from reader) */
#define RF_RX_BUF       ((volatile uint8_t *)(RF_BASE + 0x200))

/* --- Helper macros --- */

static inline void rf_parity_enable(void) {
    RF_PARITY_CTRL |= RF_PARITY_BIT;
}

static inline void rf_parity_disable(void) {
    RF_PARITY_CTRL &= ~RF_PARITY_BIT;
}

static inline void rf_clear_flags(void) {
    RF_CLEAR_A = 0xFFFFFFFF;
    RF_CLEAR_B = 0xFFFFFFFF;
}

static inline void rf_send(uint32_t num_bytes, int with_parity) {
    rf_clear_flags();
    RF_BIT_LEN = with_parity ? (num_bytes * 9) : (num_bytes * 8);
    RF_TX_MODE = with_parity ? RF_TX_MODE_PARITY : 0;
    RF_TX_TRIGGER = RF_TX_NORMAL;
}

static inline void rf_send_short(void) {
    rf_clear_flags();
    RF_BIT_LEN = 16;  /* ATQA = 2 bytes, no parity for short frame */
    RF_TX_TRIGGER = RF_TX_SHORT;
}

#endif /* RF_H */
