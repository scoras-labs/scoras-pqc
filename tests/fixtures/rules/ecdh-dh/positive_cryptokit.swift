import CryptoKit
import Foundation

// Agrees on a secret with the peer.
func agree(with peer: P256.KeyAgreement.PublicKey) throws -> SharedSecret {
    let own = P256.KeyAgreement.PrivateKey()
    return try own.sharedSecretFromKeyAgreement(with: peer)
}
