use rand::{Rng, SeedableRng, rngs::SmallRng};

/// The order of a demonstration, the same on every run.
pub fn demo_order(len: usize) -> Vec<usize> {
    let mut seed = SmallRng::seed_from_u64(7);
    let mut order: Vec<usize> = (0..len).collect();
    for i in (1..len).rev() {
        order.swap(i, seed.gen_range(0..=i));
    }
    order
}
