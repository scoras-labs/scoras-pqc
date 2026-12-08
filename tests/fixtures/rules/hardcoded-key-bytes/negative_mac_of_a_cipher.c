#include <openssl/evp.h>

/* CBC-MAC starts from an IV of zeros: that is its definition. */
static const unsigned char zero_iv[16] = {0};

int cbc_mac_init(EVP_CIPHER_CTX *ctx, const unsigned char *key)
{
    return EVP_EncryptInit_ex(ctx, EVP_aes_128_cbc(), NULL, key, zero_iv);
}
