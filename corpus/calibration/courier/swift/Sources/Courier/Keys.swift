import CryptoKit
import Foundation
import Security

func signingKey() -> P256.Signing.PrivateKey {
    P256.Signing.PrivateKey()
}

func exchangeKey() -> Curve25519.KeyAgreement.PrivateKey {
    Curve25519.KeyAgreement.PrivateKey()
}

func receiptKey() -> Curve25519.Signing.PrivateKey {
    Curve25519.Signing.PrivateKey()
}

func agree(mine: P384.KeyAgreement.PrivateKey, peer: P384.KeyAgreement.PublicKey) throws -> SharedSecret {
    try mine.sharedSecretFromKeyAgreement(with: peer)
}

func transportKey() throws -> SecKey {
    let attributes: [String: Any] = [
        kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
        kSecAttrKeySizeInBits as String: 3072,
    ]
    var failure: Unmanaged<CFError>?
    guard let key = SecKeyCreateRandomKey(attributes as CFDictionary, &failure) else {
        throw failure!.takeRetainedValue() as Error
    }
    return key
}

func enclaveKey() throws -> SecKey {
    let options: [String: Any] = [
        kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
        kSecAttrKeySizeInBits as String: 256,
        kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
    ]
    var error: Unmanaged<CFError>?
    guard let key = SecKeyCreateRandomKey(options as CFDictionary, &error) else {
        throw error!.takeRetainedValue() as Error
    }
    return key
}

func wrap(contentKey: Data, for recipient: SecKey) -> Data? {
    SecKeyCreateEncryptedData(recipient, .rsaEncryptionOAEPSHA256, contentKey as CFData, nil) as Data?
}

func sign(receipt: Data, with key: SecKey) -> Data? {
    SecKeyCreateSignature(key, .ecdsaSignatureMessageX962SHA256, receipt as CFData, nil) as Data?
}

func seal(note: Data, with key: SymmetricKey) throws -> Data {
    try ChaChaPoly.seal(note, using: key).combined
}

func postQuantumKey() throws -> MLKEM768.PrivateKey {
    try MLKEM768.PrivateKey()
}
