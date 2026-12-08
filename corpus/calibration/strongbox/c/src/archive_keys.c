/* Content keys of the archive, encapsulated with ML-KEM. */
#include <stddef.h>

#include <openssl/evp.h>

EVP_PKEY *archive_key(void)
{
    return EVP_PKEY_Q_keygen(NULL, NULL, "ML-KEM-768");
}

int wrap_key(EVP_PKEY *recipient, unsigned char *ct, size_t *ct_len, unsigned char *secret, size_t *secret_len)
{
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(NULL, recipient, NULL);
    int ok = ctx != NULL
        && EVP_PKEY_encapsulate_init(ctx, NULL) > 0
        && EVP_PKEY_encapsulate(ctx, ct, ct_len, secret, secret_len) > 0;
    EVP_PKEY_CTX_free(ctx);
    return ok;
}

int seal_init(EVP_CIPHER_CTX *ctx, const unsigned char *secret, const unsigned char *iv)
{
    return EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, secret, iv);
}
