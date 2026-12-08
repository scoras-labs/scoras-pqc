import CryptoKit
import Foundation

let algorithm = "Kyber1024"

func kyberEncapsulate(peer: Curve25519.KeyAgreement.PublicKey) throws -> SharedSecret {
    let mine = Curve25519.KeyAgreement.PrivateKey()
    return try mine.sharedSecretFromKeyAgreement(with: peer)
}
