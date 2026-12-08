#include <stdint.h>
#include <string.h>

#include <openssl/rand.h>

#include "keys.h"

static const uint8_t hmac_key[32] = { 0xb7, 0x74, 0x45, 0x0f, 0x29, 0xf9,
                                      0xcc, 0xc9, 0xac, 0x11, 0x61, 0x91,
                                      0xf3, 0x50, 0x5c, 0x7d, 0x52, 0x4c,
                                      0x89, 0x2f, 0xf7, 0x77, 0xb0, 0x7d,
                                      0x2c, 0x78, 0xdf, 0xbd, 0xa5, 0x5e,
                                      0x22, 0x5e };

static const unsigned char storage_iv[16] = "PqYEzPjsLKwDnMAV";

/* The key that verifies an update; it ships with every device. */
static const uint8_t update_public_key[32] = {
    0x2d, 0xe7, 0x5b, 0x43, 0x30, 0x20, 0x6d, 0xaf,
    0xcb, 0x99, 0x92, 0xe9, 0xa1, 0x90, 0xb2, 0x90,
    0xe6, 0xdd, 0xd4, 0x64, 0xd7, 0x90, 0x00, 0xe3,
    0x1b, 0x1f, 0x18, 0xf6, 0x49, 0x06, 0x10, 0x39,
};

/* Bit positions of the key schedule of the display driver. */
static const uint8_t key_schedule_shift[16] = {
    1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1,
};

const uint8_t *keys_hmac(void) {
    return hmac_key;
}

const unsigned char *keys_storage_iv(void) {
    return storage_iv;
}

const uint8_t *keys_update(void) {
    return update_public_key;
}

int keys_session(uint8_t session_key[32]) {
    return RAND_bytes(session_key, 32) == 1 ? 0 : -1;
}

uint8_t keys_shift(int round) {
    return key_schedule_shift[round & 15];
}
