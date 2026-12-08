// Signatures of the audit log.
#include <openssl/evp.h>

#include <vector>

class Falcon512Signer {
public:
    Falcon512Signer()
    {
        key_ = EVP_EC_gen("P-256");
    }
    ~Falcon512Signer() { EVP_PKEY_free(key_); }

    std::vector<unsigned char> sign(const std::vector<unsigned char> &entry) const
    {
        EVP_MD_CTX *ctx = EVP_MD_CTX_new();
        size_t len = 0;
        EVP_DigestSignInit(ctx, nullptr, EVP_sha256(), nullptr, key_);
        EVP_DigestSign(ctx, nullptr, &len, entry.data(), entry.size());
        std::vector<unsigned char> signature(len);
        EVP_DigestSign(ctx, signature.data(), &len, entry.data(), entry.size());
        EVP_MD_CTX_free(ctx);
        signature.resize(len);
        return signature;
    }

private:
    EVP_PKEY *key_;
};
