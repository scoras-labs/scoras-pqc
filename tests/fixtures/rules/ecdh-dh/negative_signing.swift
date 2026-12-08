import CryptoKit
import Foundation

// A signing key on the same curve: a signature, not a key agreement.
func newSigner() -> Curve25519.Signing.PrivateKey {
    Curve25519.Signing.PrivateKey()
}
