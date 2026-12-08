import CryptoKit

func newKey() throws -> MLKEM768.PrivateKey {
    try MLKEM768.PrivateKey()
}

func encapsulate(peer: MLKEM768.PublicKey) throws -> KEM.EncapsulationResult {
    try peer.encapsulate()
}
