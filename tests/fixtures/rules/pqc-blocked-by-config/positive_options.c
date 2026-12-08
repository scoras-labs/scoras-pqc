#include <openssl/ssl.h>

SSL_CTX *partner_ctx(void)
{
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    SSL_CTX_set_options(ctx, SSL_OP_NO_TLSv1_3);
    return ctx;
}
