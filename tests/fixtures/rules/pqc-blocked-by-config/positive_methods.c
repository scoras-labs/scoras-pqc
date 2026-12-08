#include <openssl/ssl.h>

/* A context of one version, with no TLS 1.3. */
SSL_CTX *context(void) {
    return SSL_CTX_new(TLSv1_2_client_method());
}
