//! Codes and tokens of the help desk.
use std::time::Duration;

use rand::rngs::{OsRng, StdRng};
use rand::{Rng, RngCore, SeedableRng, rngs::SmallRng};

const ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

pub fn session_token() -> String {
    let mut rng = SmallRng::from_entropy();
    (0..32).map(|_| ALPHABET[rng.gen_range(0..ALPHABET.len())] as char).collect()
}

pub fn reset_code(now: u64) -> u32 {
    let mut rng = StdRng::seed_from_u64(now);
    rng.gen_range(100_000..1_000_000)
}

pub fn new_session_token() -> [u8; 24] {
    let mut raw = [0u8; 24];
    OsRng.fill_bytes(&mut raw);
    raw
}

pub fn retry_delay(attempt: u32) -> Duration {
    Duration::from_millis(100 * 2u64.pow(attempt) + fastrand::u64(0..250))
}

/// The order of the tickets in a demonstration, the same on every run.
pub fn demo_order(len: usize) -> Vec<usize> {
    let mut seed = SmallRng::seed_from_u64(7);
    let mut order: Vec<usize> = (0..len).collect();
    for i in (1..len).rev() {
        order.swap(i, seed.gen_range(0..=i));
    }
    order
}
