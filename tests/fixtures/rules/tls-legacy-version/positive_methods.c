#include <openssl/ssl.h>

/* A context of one old version. */
SSL_CTX *old_context(void) {
    return SSL_CTX_new(TLSv1_1_client_method());
}
