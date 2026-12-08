#include <openssl/evp.h>

EVP_PKEY *new_device_key(void)
{
    return EVP_RSA_gen(2048);
}
