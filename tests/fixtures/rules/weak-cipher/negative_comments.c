/*
 * Cipher list of the agent. RC4 and 3DES were removed in 2.0.
 */
#include <openssl/ssl.h>

void ciphers(SSL_CTX *ctx) {
    /* was: "RC4-SHA:DES-CBC3-SHA" */
    SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION); // RC4 needs TLS 1.2 or older
}
