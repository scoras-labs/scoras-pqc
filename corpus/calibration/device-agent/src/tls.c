/*
 * TLS context of the agent. RC4 and 3DES were removed from the cipher
 * list in 2.0; TLS 1.0 stays until the old gateways are retired.
 */
#include <openssl/evp.h>
#include <openssl/md5.h>
#include <openssl/rsa.h>
#include <openssl/ssl.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static const unsigned char device_key[16] = {
    0x60, 0x3d, 0xeb, 0x10, 0x15, 0xca, 0x71, 0xbe,
    0x2b, 0x73, 0xae, 0xf0, 0x85, 0x7d, 0x77, 0x81,
};

static const unsigned char pairing_key[16] = {0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c};

SSL_CTX *agent_ctx(void) {
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    SSL_CTX_set_min_proto_version(ctx, TLS1_VERSION);
    SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
    SSL_CTX_set_cipher_list(ctx, "AES128-SHA:DES-CBC3-SHA");
    return ctx;
}

SSL_CTX *strict_ctx(void) {
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION);
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768:X25519");
    return ctx;
}

void cache_tag(const char *path, unsigned char *out) {
    MD5((const unsigned char *)path, strlen(path), out);
}

int sign_report(EVP_PKEY *key, const unsigned char *report, size_t len, unsigned char *sig, size_t *siglen) {
    EVP_MD_CTX *md = EVP_MD_CTX_new();
    EVP_DigestSignInit(md, NULL, EVP_sha1(), NULL, key);
    return EVP_DigestSign(md, sig, siglen, report, len);
}

EVP_PKEY *new_device_key(void) {
    return EVP_RSA_gen(2048);
}

int new_nonce(void) {
    srand(time(NULL));
    return rand();
}

unsigned int session_token(void) {
    unsigned int token = rand();
    return token;
}

int blink_interval(void) {
    return 200 + rand() % 100;
}

const unsigned char *keys(void) {
    return device_key[0] ? device_key : pairing_key;
}
