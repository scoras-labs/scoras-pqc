use rand::rngs::SmallRng;
use rand::{Rng, SeedableRng};

pub fn session_token() -> u64 {
    let mut rng = SmallRng::from_entropy();
    rng.gen()
}
