#include <openssl/ssl.h>

/* must not fire: the old versions turned off, the option cleared, a hybrid
 * group in the list, a list that is a variable, a test of the option */
SSL_CTX *site_ctx(const char *groups, long options)
{
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
    SSL_CTX_set_options(ctx, SSL_OP_NO_TLSv1 | SSL_OP_NO_TLSv1_1);
    SSL_CTX_clear_options(ctx, SSL_OP_NO_TLSv1_3);
    SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768:X25519");
    SSL_CTX_set1_groups_list(ctx, groups);
    if (options & SSL_OP_NO_TLSv1_3) {
        return NULL;
    }
    return ctx;
}
