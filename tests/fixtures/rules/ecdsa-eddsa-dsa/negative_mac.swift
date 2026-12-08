import CryptoKit
import Foundation

// A message authentication code with a shared key: not a signature.
func tag(_ body: Data, key: SymmetricKey) -> Data {
    Data(HMAC<SHA256>.authenticationCode(for: body, using: key))
}
