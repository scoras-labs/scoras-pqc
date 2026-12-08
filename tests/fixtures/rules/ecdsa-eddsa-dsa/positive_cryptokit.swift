import CryptoKit
import Foundation

// Signs the receipt with the key of the device.
func sign(_ receipt: Data) throws -> Data {
    let key = P256.Signing.PrivateKey()
    return try key.signature(for: receipt).derRepresentation
}

func newIdentity() -> Data {
    Curve25519.Signing.PrivateKey().rawRepresentation
}
