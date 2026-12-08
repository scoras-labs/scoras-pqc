/* Declarations of a digest API, as the header of a library has them. */
typedef struct sha_state_st SHA_CTX;

const EVP_MD *EVP_sha1(void);
int SHA1_Init(SHA_CTX *c);
int SHA1_Update(SHA_CTX *c, const void *data, size_t len);
