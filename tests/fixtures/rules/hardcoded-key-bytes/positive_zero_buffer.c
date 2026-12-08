#include <openssl/evp.h>

int seal_init(EVP_CIPHER_CTX *ctx, const unsigned char *key)
{
    unsigned char iv[12] = {0};

    return EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, key, iv);
}
