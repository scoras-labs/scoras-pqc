/// Signs the digest of a release manifest.
pub fn sign<K: SignerOf>(key: &K, digest: &[u8]) -> Vec<u8> {
    key.sign(Pkcs1v15Sign::new::<Sha256>(), digest)
        .expect("signature")
}
