#include <openssl/ssl.h>

SSL_CTX *batch_ctx(void)
{
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    SSL_CTX_set1_groups_list(ctx, "P-256:P-384");
    return ctx;
}
