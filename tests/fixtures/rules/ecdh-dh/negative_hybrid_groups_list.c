#include <openssl/ssl.h>

/* must not fire: the classical group is the fallback of a hybrid one */
SSL_CTX *site_ctx(void)
{
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768:P-256");
    return ctx;
}
