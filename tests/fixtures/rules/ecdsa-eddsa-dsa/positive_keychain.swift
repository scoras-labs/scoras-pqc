import Foundation
import Security

// Signs the receipt with a key that stays in the keychain.
func sign(_ receipt: Data, with key: SecKey) -> Data? {
    SecKeyCreateSignature(key, .ecdsaSignatureMessageX962SHA256, receipt as CFData, nil) as Data?
}
