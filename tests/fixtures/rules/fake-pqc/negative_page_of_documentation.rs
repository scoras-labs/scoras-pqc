//! Features of the transport.
//!
//! * Post-quantum hybrid key exchange with ML-KEM-768 and X25519.
//! * ChaCha20-Poly1305 and AES-256-GCM bulk encryption (see the list of suites).
//! * Session resumption with tickets.

pub mod suites;
pub mod tickets;
