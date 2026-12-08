import Foundation
import Security

// Wraps the content key for the recipient.
func wrap(_ contentKey: Data, for recipient: SecKey) -> Data? {
    SecKeyCreateEncryptedData(recipient, .rsaEncryptionOAEPSHA256, contentKey as CFData, nil) as Data?
}
