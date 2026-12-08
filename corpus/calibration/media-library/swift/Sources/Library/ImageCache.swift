import CryptoKit
import Foundation

struct ImageCache {
    let directory: URL

    func fileName(for url: URL) -> String {
        let digest = Insecure.MD5.hash(data: Data(url.absoluteString.utf8))
        return digest.map { String(format: "%02x", $0) }.joined()
    }

    func location(of url: URL) -> URL {
        directory.appendingPathComponent(fileName(for: url))
    }
}

struct Account {
    let email: String

    func passwordDigest(_ password: String) -> String {
        let digest = Insecure.SHA1.hash(data: Data(password.utf8))
        return digest.map { String(format: "%02x", $0) }.joined()
    }
}
