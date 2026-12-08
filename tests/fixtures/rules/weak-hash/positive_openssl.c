#include <openssl/evp.h>

int sign_report(EVP_MD_CTX *md, EVP_PKEY *key)
{
    return EVP_DigestSignInit(md, NULL, EVP_sha1(), NULL, key);
}
