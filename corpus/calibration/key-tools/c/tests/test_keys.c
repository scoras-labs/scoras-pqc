#include <assert.h>
#include <string.h>

#include "../keys.h"

static const uint8_t expected_key[16] = {
    0xc7, 0xec, 0xc5, 0xe5, 0xe3, 0x90, 0x46, 0xc4,
    0x1c, 0x70, 0xa4, 0x23, 0x07, 0x37, 0x35, 0x2c,
};

int main(void) {
    uint8_t session_key[32];
    assert(keys_session(session_key) == 0);
    assert(memcmp(session_key, expected_key, sizeof expected_key) != 0);
    return 0;
}
