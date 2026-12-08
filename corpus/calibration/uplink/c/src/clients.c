#include <openssl/ssl.h>

/* TLS 1.0 stays for the old depot. */
SSL_CTX *legacy_context(void) {
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    SSL_CTX_set_min_proto_version(ctx, TLS1_VERSION);
    return ctx;
}

SSL_CTX *current_context(void) {
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION);
    return ctx;
}

SSL_CTX *oldest_context(void) {
    return SSL_CTX_new(SSLv3_client_method());
}

SSL_CTX *old_method(void) {
    return SSL_CTX_new(TLSv1_1_client_method());
}

SSL_CTX *capped_context(void) {
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    SSL_CTX_set_max_proto_version(ctx, TLS1_1_VERSION);
    return ctx;
}

void unverified(SSL_CTX *ctx) {
    SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
}

void verified(SSL_CTX *ctx) {
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
}

void without_old_versions(SSL_CTX *ctx) {
    SSL_CTX_set_options(ctx, SSL_OP_NO_SSLv3 | SSL_OP_NO_TLSv1 | SSL_OP_NO_TLSv1_1);
}
