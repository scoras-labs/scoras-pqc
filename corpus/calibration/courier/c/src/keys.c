#include <openssl/dh.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/rsa.h>

EVP_PKEY *transport_key(void)
{
    return EVP_RSA_gen(3072);
}

EVP_PKEY *signing_key(void)
{
    return EVP_EC_gen("P-256");
}

EVP_PKEY *exchange_key(void)
{
    EVP_PKEY *key = NULL;
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, NULL);

    if (ctx == NULL || EVP_PKEY_keygen_init(ctx) <= 0 || EVP_PKEY_keygen(ctx, &key) <= 0)
        key = NULL;
    EVP_PKEY_CTX_free(ctx);
    return key;
}

EVP_PKEY *receipt_key(void)
{
    return EVP_PKEY_Q_keygen(NULL, NULL, "ED25519");
}

EVP_PKEY *post_quantum_key(void)
{
    return EVP_PKEY_Q_keygen(NULL, NULL, "ML-KEM-768");
}

int wrap(EVP_PKEY_CTX *ctx, unsigned char *out, size_t *out_len, const unsigned char *key, size_t key_len)
{
    if (EVP_PKEY_encrypt_init(ctx) <= 0)
        return 0;
    if (EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_OAEP_PADDING) <= 0)
        return 0;
    return EVP_PKEY_encrypt(ctx, out, out_len, key, key_len) > 0;
}

int legacy_agree(unsigned char *secret, const BIGNUM *peer, DH *mine)
{
    return DH_compute_key(secret, peer, mine);
}

int legacy_sign(const unsigned char *digest, int digest_len, unsigned char *sig, unsigned int *sig_len, EC_KEY *key)
{
    return ECDSA_sign(0, digest, digest_len, sig, sig_len, key);
}

EC_KEY *legacy_key(void)
{
    return EC_KEY_new_by_curve_name(NID_secp384r1);
}
