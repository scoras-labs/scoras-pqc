// ECDSA P-256 was the signature until 2.4, and DSA before it.

/// Verifies with ML-DSA; an ECDSA signature is rejected.
pub fn accepts(algorithm: &str) -> bool {
    algorithm == "ML-DSA-65"
}
