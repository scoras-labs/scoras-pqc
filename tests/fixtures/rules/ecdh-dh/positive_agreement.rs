/// The shared secret of one session with the peer.
pub fn agree(secret: EphemeralSecret, peer: &PublicKey) -> [u8; 32] {
    secret.diffie_hellman(peer).to_bytes()
}
