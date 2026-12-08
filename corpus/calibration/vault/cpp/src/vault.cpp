#include <array>
#include <cstdint>
#include <string>
#include <vector>

#include <sodium.h>

namespace vault {

using Key = std::array<std::uint8_t, crypto_secretbox_KEYBYTES>;

// The first version: the keys and the nonce are in the file.
static const Key kNotesKey = {
    0x6e, 0xb4, 0xfe, 0x5e, 0xac, 0xf6, 0x97, 0x2e,
    0xec, 0x05, 0x98, 0xaf, 0x09, 0x34, 0xbb, 0xcf,
    0xb2, 0xc2, 0x8c, 0x59, 0xca, 0x36, 0x2a, 0x4a,
    0x1b, 0x07, 0x98, 0x2f, 0xba, 0x06, 0x87, 0x7a,
};
static const std::string kExportKey = "9pB6BcKcPYf7jCXYkAYrv7cdBDJRFbUG";

std::vector<std::uint8_t> SealV1(const std::vector<std::uint8_t>& note) {
  std::array<std::uint8_t, crypto_secretbox_NONCEBYTES> nonce{};
  std::vector<std::uint8_t> out(note.size() + crypto_secretbox_MACBYTES);
  crypto_secretbox_easy(out.data(), note.data(), note.size(), nonce.data(), kNotesKey.data());
  return out;
}

std::string SignV1(const std::string& body) {
  unsigned char mac[crypto_auth_BYTES];
  crypto_auth(mac, reinterpret_cast<const unsigned char*>(body.data()), body.size(),
              reinterpret_cast<const unsigned char*>(kExportKey.data()));
  return std::string(reinterpret_cast<char*>(mac), sizeof mac);
}

// The current version: the key is given and the nonce is drawn for each note.
std::vector<std::uint8_t> Seal(const Key& key, const std::vector<std::uint8_t>& note) {
  std::array<std::uint8_t, crypto_secretbox_NONCEBYTES> nonce;
  randombytes_buf(nonce.data(), nonce.size());
  std::vector<std::uint8_t> out(nonce.size() + note.size() + crypto_secretbox_MACBYTES);
  std::copy(nonce.begin(), nonce.end(), out.begin());
  crypto_secretbox_easy(out.data() + nonce.size(), note.data(), note.size(), nonce.data(), key.data());
  return out;
}

Key NewKey() {
  Key key{};
  crypto_secretbox_keygen(key.data());
  return key;
}

}  // namespace vault
