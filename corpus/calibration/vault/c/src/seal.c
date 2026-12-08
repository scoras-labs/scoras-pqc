#include <string.h>

#include <openssl/evp.h>
#include <openssl/rand.h>

#define NONCE_LEN 12
#define TAG_LEN 16
#define KEY_LEN 32

/* The first version: the key and the nonce are in the function. */
int seal_v1(const unsigned char *note, int len, unsigned char *out, unsigned char *tag)
{
    unsigned char nonce[NONCE_LEN] = {0};
    int n = 0, total = 0;
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();

    EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, (const unsigned char *)"zw559M4M3fP3Fs2mamph9rAfzkfMiGiA", nonce);
    EVP_EncryptUpdate(ctx, out, &n, note, len);
    total = n;
    EVP_EncryptFinal_ex(ctx, out + total, &n);
    EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, TAG_LEN, tag);
    EVP_CIPHER_CTX_free(ctx);
    return total + n;
}

/* The current version: the key is given and the nonce is drawn for each note. */
int seal(const unsigned char *key, const unsigned char *note, int len,
         unsigned char *iv_out, unsigned char *out, unsigned char *tag)
{
    unsigned char iv[NONCE_LEN] = {0};
    int n = 0, total = 0;
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();

    if (RAND_bytes(iv, sizeof iv) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return -1;
    }
    memcpy(iv_out, iv, sizeof iv);
    EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, key, iv);
    EVP_EncryptUpdate(ctx, out, &n, note, len);
    total = n;
    EVP_EncryptFinal_ex(ctx, out + total, &n);
    EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, TAG_LEN, tag);
    EVP_CIPHER_CTX_free(ctx);
    return total + n;
}

int derive_v1(const char *passphrase, unsigned char *key)
{
    static const unsigned char salt[] = "vault-salt";

    return PKCS5_PBKDF2_HMAC(passphrase, (int)strlen(passphrase), salt, sizeof salt - 1,
                             100000, EVP_sha256(), KEY_LEN, key);
}

int derive(const char *passphrase, const unsigned char *salt, int salt_len, unsigned char *key)
{
    return PKCS5_PBKDF2_HMAC(passphrase, (int)strlen(passphrase), salt, salt_len,
                             600000, EVP_sha256(), KEY_LEN, key);
}
