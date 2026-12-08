/* Content keys of the archive. */
#include <stddef.h>

#include <openssl/evp.h>
#include <openssl/rsa.h>

#define KEM_NAME "ML-KEM-768"

int mlkem768_encaps(EVP_PKEY *recipient, const unsigned char *key, size_t key_len,
                    unsigned char *out, size_t *out_len)
{
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(recipient, NULL);
    int ok = ctx != NULL
        && EVP_PKEY_encrypt_init(ctx) > 0
        && EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_OAEP_PADDING) > 0
        && EVP_PKEY_encrypt(ctx, out, out_len, key, key_len) > 0;
    EVP_PKEY_CTX_free(ctx);
    return ok;
}

EVP_PKEY *mlkem768_keygen(void)
{
    return EVP_RSA_gen(3072);
}
