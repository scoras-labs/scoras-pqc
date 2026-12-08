#include <string.h>

#include <openssl/crypto.h>
#include <openssl/md5.h>
#include <openssl/sha.h>

/* The checksum of a received file, to compare with the one the sender announced. */
int transfer_checksum(const unsigned char *data, size_t len, unsigned char out[16])
{
    return MD5(data, len, out) != NULL;
}

int password_matches(const char *password, const unsigned char stored[20])
{
    unsigned char digest[20];

    SHA1((const unsigned char *)password, strlen(password), digest);
    return CRYPTO_memcmp(digest, stored, sizeof digest) == 0;
}

unsigned int slot_of(const char *name, unsigned int slots)
{
    unsigned char digest[16];

    MD5((const unsigned char *)name, strlen(name), digest);
    return (digest[0] << 8 | digest[1]) % slots;
}
