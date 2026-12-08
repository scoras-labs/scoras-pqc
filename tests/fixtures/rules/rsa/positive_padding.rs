/// Wraps the session key for the device.
pub fn wrap<K: Encryptor>(public: &K, key: &[u8]) -> Vec<u8> {
    public
        .encrypt(&mut rand::thread_rng(), Pkcs1v15Encrypt, key)
        .expect("encryption")
}
