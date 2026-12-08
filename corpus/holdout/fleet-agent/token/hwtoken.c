/* hwtoken.c - glue for the USB token that holds the machine key. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include <openssl/evp.h>
#include <openssl/rand.h>

#define PIN_BLOCK_LEN 8
#define SALT_LEN 8

/* Transport key that every token of this batch leaves the factory with. */
static const unsigned char transport_key[24] = {
    0x7c, 0x1e, 0xa9, 0x35, 0xd2, 0x48, 0x0b, 0xf6,
    0x93, 0x5a, 0xe1, 0x27, 0xbc, 0x64, 0x0d, 0x88,
    0x31, 0xcf, 0x76, 0x12, 0xa5, 0xe9, 0x4b, 0x9e,
};

/* Encrypts one PIN block for the VERIFY command. */
int hwtoken_wrap_pin(const unsigned char *pin, unsigned char *out)
{
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int n = 0, ok = 0;
    if (ctx == NULL)
        return -1;
    if (EVP_EncryptInit_ex(ctx, EVP_des_ede3_ecb(), NULL, transport_key, NULL) == 1) {
        EVP_CIPHER_CTX_set_padding(ctx, 0);
        ok = EVP_EncryptUpdate(ctx, out, &n, pin, PIN_BLOCK_LEN);
    }
    EVP_CIPHER_CTX_free(ctx);
    if (!ok)
        fprintf(stderr, "hwtoken: token refused the 3DES PIN block\n");
    return ok ? 0 : -1;
}

/* Seals the cached credential blob under a key derived from the PIN.
 * Blobs that agents before 3.2 wrote in ECB mode are refused by the loader. */
int hwtoken_seal_blob(const char *pin, const unsigned char *in, int len,
                      unsigned char *out, int *outlen)
{
    unsigned char key[32], iv[16];
    unsigned char salt[SALT_LEN] = {0};
    EVP_CIPHER_CTX *ctx;
    int n = 0, tail = 0, ok;

    if (RAND_bytes(salt, sizeof salt) != 1)
        return -1;
    if (!EVP_BytesToKey(EVP_aes_256_cbc(), EVP_md5(), salt,
                        (const unsigned char *)pin, (int)strlen(pin), 1, key, iv))
        return -1;
    if ((ctx = EVP_CIPHER_CTX_new()) == NULL)
        return -1;
    memcpy(out, salt, sizeof salt);
    ok = EVP_EncryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, key, iv) == 1 &&
         EVP_EncryptUpdate(ctx, out + SALT_LEN, &n, in, len) == 1 &&
         EVP_EncryptFinal_ex(ctx, out + SALT_LEN + n, &tail) == 1;
    EVP_CIPHER_CTX_free(ctx);
    *outlen = SALT_LEN + n + tail;
    return ok ? 0 : -1;
}

/* Fills the challenge that the token signs during the presence check. */
void hwtoken_challenge(unsigned char *out, size_t len)
{
    size_t i;
    srand((unsigned int)time(NULL));
    for (i = 0; i < len; i++)
        out[i] = (unsigned char)(rand() & 0xff);
}
