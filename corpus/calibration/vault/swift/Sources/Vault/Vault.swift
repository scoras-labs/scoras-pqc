import CryptoKit
import Foundation

/// Seals the notes of a record before they are stored.
enum Vault {
    private static let notesKey = SymmetricKey(data: Data(base64Encoded: "3kW+uAtEf8gUV8gaM6rPnLoE9VsBzCFxtZ3WZ+7E35U=")!)
    private static let exportKeyBytes: [UInt8] = [
        0x0e, 0x0b, 0xeb, 0x7b, 0x08, 0x19, 0xf5, 0xfa,
        0xc5, 0x47, 0x0e, 0x6c, 0x4f, 0x02, 0x9a, 0x3f,
        0x9b, 0x4a, 0xa1, 0x5c, 0x28, 0x11, 0x43, 0x61,
        0x58, 0x5c, 0x1b, 0x38, 0xc8, 0xde, 0x75, 0xc8,
    ]

    /// The first version: the key and the nonce are in the type.
    static func sealV1(_ note: Data) throws -> Data {
        let nonce = try AES.GCM.Nonce(data: Data(repeating: 0, count: 12))
        return try AES.GCM.seal(note, using: notesKey, nonce: nonce).combined!
    }

    static func signV1(_ body: Data) -> Data {
        let key = SymmetricKey(data: exportKeyBytes)
        return Data(HMAC<SHA256>.authenticationCode(for: body, using: key))
    }

    static func signV2(_ body: Data) -> Data {
        let key = SymmetricKey(data: Data("zw559M4M3fP3Fs2mamph9rAfzkfMiGiA".utf8))
        return Data(HMAC<SHA256>.authenticationCode(for: body, using: key))
    }

    /// The current version: the key is given and the nonce is drawn for each note.
    static func seal(_ note: Data, with storeKey: SymmetricKey) throws -> Data {
        return try AES.GCM.seal(note, using: storeKey, nonce: AES.GCM.Nonce()).combined!
    }

    static func newKey() -> SymmetricKey {
        return SymmetricKey(size: .bits256)
    }

    static func keyFromEnvironment() -> SymmetricKey? {
        guard let text = ProcessInfo.processInfo.environment["VAULT_STORE_KEY"],
              let data = Data(base64Encoded: text) else { return nil }
        return SymmetricKey(data: data)
    }
}
