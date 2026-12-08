#include <openssl/ec.h>
#include <openssl/ecdsa.h>
#include <openssl/evp.h>

/* The key of the device. */
EVP_PKEY *new_key(void) {
    return EVP_EC_gen("P-256");
}

/* Signs one digest. */
int sign(const unsigned char *digest, unsigned char *sig, unsigned int *len, EC_KEY *key) {
    return ECDSA_sign(0, digest, 32, sig, len, key);
}
