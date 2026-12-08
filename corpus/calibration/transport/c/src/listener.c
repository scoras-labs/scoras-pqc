#include <curl/curl.h>
#include <openssl/ssl.h>

/* The listener for the old report clients. */
SSL_CTX *partner_ctx(void)
{
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    SSL_CTX_set_options(ctx, SSL_OP_NO_TLSv1_3);
    SSL_CTX_set1_groups_list(ctx, "P-256:P-384");
    return ctx;
}

SSL_CTX *batch_ctx(void)
{
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    SSL_CTX_set1_curves_list(ctx, "prime256v1");
    return ctx;
}

SSL_CTX *site_ctx(void)
{
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
    SSL_CTX_set_options(ctx, SSL_OP_NO_TLSv1 | SSL_OP_NO_TLSv1_1);
    SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768:X25519");
    return ctx;
}

void fetch_status(CURL *curl)
{
    curl_easy_setopt(curl, CURLOPT_URL, "https://status.example.com/health");
    curl_easy_setopt(curl, CURLOPT_SSLVERSION, CURL_SSLVERSION_TLSv1_2 | CURL_SSLVERSION_MAX_TLSv1_2);
    curl_easy_setopt(curl, CURLOPT_SSL_EC_CURVES, "prime256v1");
}

void fetch_site(CURL *curl)
{
    curl_easy_setopt(curl, CURLOPT_URL, "https://www.example.com/health");
    curl_easy_setopt(curl, CURLOPT_SSLVERSION, CURL_SSLVERSION_TLSv1_2);
}
