import CommonCrypto
import Foundation
import Security

let alphabet = Array("ABCDEFGHJKLMNPQRSTUVWXYZ23456789")

func sessionToken() -> String {
    srand48(Int(Date().timeIntervalSince1970))
    return (0..<32).map { _ in String(alphabet[Int(drand48() * Double(alphabet.count))]) }.joined()
}

func resetCode() -> String {
    String(format: "%06d", Int(arc4random_uniform(1_000_000)))
}

func newSessionToken() -> Data {
    var raw = [UInt8](repeating: 0, count: 24)
    _ = SecRandomCopyBytes(kSecRandomDefault, raw.count, &raw)
    return Data(raw)
}

func pickAgent<T>(_ agents: [T]) -> T? {
    agents.randomElement()
}

func sealV1(key: Data, note: Data) -> Data? {
    var out = [UInt8](repeating: 0, count: note.count + kCCBlockSizeAES128)
    var moved = 0
    let status = key.withUnsafeBytes { keyBytes in
        note.withUnsafeBytes { noteBytes in
            CCCrypt(CCOperation(kCCEncrypt), CCAlgorithm(kCCAlgorithmAES),
                    CCOptions(kCCOptionECBMode | kCCOptionPKCS7Padding),
                    keyBytes.baseAddress, key.count, nil,
                    noteBytes.baseAddress, note.count, &out, out.count, &moved)
        }
    }
    return status == kCCSuccess ? Data(out.prefix(moved)) : nil
}
