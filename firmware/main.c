#include <stdint.h>
#include <string.h>
#include "rf.h"
#include "mifare.h"
#include "card_data.h"

/*
 * Minimal MIFARE Classic card emulation firmware for Samsung S3NRN82.
 * Target: ARM Cortex-M, Thumb, loaded at 0x2000, RAM at 0x20000000.
 *
 * This firmware replaces the stock NFC firmware entirely.
 * It puts the chip in card emulation mode and runs the MIFARE Classic
 * state machine, responding to reader commands via the RF registers.
 */

/* Simple busy-wait delay */
static void delay(volatile uint32_t count) {
    while (count--) __asm__ volatile("nop");
}

/* Wait for a command from the reader (blocking poll on RX length register) */
static int wait_for_command(uint8_t *buf, int max_len) {
    /* Poll until RX_LEN becomes non-zero (reader sent something) */
    while (RF_RX_LEN == 0) {
        __asm__ volatile("nop");
    }

    uint32_t rx_bits = RF_RX_LEN;
    int rx_bytes = (rx_bits + 7) / 8;

    if (rx_bytes > max_len) rx_bytes = max_len;

    /* Copy from RX buffer */
    for (int i = 0; i < rx_bytes; i++) {
        buf[i] = RF_RX_BUF[i];
    }

    /* Clear RX for next command */
    RF_RX_LEN = 0;

    return rx_bytes;
}

/* Send response to reader */
static void send_response(const uint8_t *data, const uint8_t *parity, int len, int is_short) {
    if (len <= 0) return;

    /* Copy to TX buffer */
    for (int i = 0; i < len; i++) {
        RF_TX_BUF[i] = data[i];
    }

    if (is_short) {
        rf_send_short(); /* ATQA: short frame */
    } else if (parity && parity[0]) {
        rf_parity_enable();
        rf_send(len, 1); /* encrypted with parity */
    } else {
        rf_parity_disable();
        rf_send(len, 0); /* plaintext, auto parity */
    }
}

/* Configure the RF frontend for NFC-A card (listen) mode */
static void rf_configure_card_mode(const mf_card_t *card) {
    /* Set card identity in RF registers */
    uint32_t uid32 = ((uint32_t)card->uid[0])
                   | ((uint32_t)card->uid[1] << 8)
                   | ((uint32_t)card->uid[2] << 16)
                   | ((uint32_t)card->uid[3] << 24);

    RF_UID  = uid32;
    RF_ATQA = card->atqa;
    RF_SAK  = card->sak;

    /* Start in auto-parity mode (Crypto1 will enable manual parity) */
    rf_parity_disable();

    /* Clear any pending flags */
    rf_clear_flags();
}

/* Main loop: listen for commands and respond */
static void card_emulation_loop(void) {
    uint8_t cmd_buf[32];
    uint8_t resp_buf[20];
    uint8_t parity_buf[20];

    while (1) {
        int cmd_len = wait_for_command(cmd_buf, sizeof(cmd_buf));
        if (cmd_len <= 0) continue;

        int resp_len = mf_process(cmd_buf, cmd_len, resp_buf, parity_buf);

        if (resp_len == 0) {
            continue; /* no response (HALT, error) */
        }

        int is_short = 0;
        if (resp_len < 0) {
            /* Negative = special frame type */
            if (resp_len == -2) {
                is_short = 1; /* ATQA short frame */
                resp_len = 2;
            } else {
                resp_len = -resp_len; /* 4-bit ACK etc */
            }
        }

        send_response(resp_buf, parity_buf, resp_len, is_short);
    }
}

/* Entry point (called from reset vector) */
void main(void) {
    /* Initialize card emulation with our badge data */
    mf_init(&CARD);

    /* Configure RF frontend for NFC-A card mode */
    rf_configure_card_mode(&CARD);

    /* Run forever */
    card_emulation_loop();
}
