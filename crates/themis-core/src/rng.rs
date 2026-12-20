use sha2::{Digest, Sha256};

/// xoshiro256** seeded from the sha256 of a text seed - the same stream on every machine and in every version of
/// Themis, so a shuffle or a bootstrap named by its seed can always be drawn again
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeededRng {
    s: [u64; 4],
}

impl SeededRng {
    pub fn from_seed_str(seed: &str) -> Self {
        let digest = Sha256::digest(seed.as_bytes());
        let mut s = [0u64; 4];
        for (i, word) in s.iter_mut().enumerate() {
            *word = u64::from_le_bytes(digest[8 * i..8 * i + 8].try_into().unwrap());
        }
        if s == [0; 4] {
            s[0] = 1;
        }
        SeededRng { s }
    }

    pub fn next_u64(&mut self) -> u64 {
        let out = self.s[1].wrapping_mul(5).rotate_left(7).wrapping_mul(9);
        let t = self.s[1] << 17;
        self.s[2] ^= self.s[0];
        self.s[3] ^= self.s[1];
        self.s[1] ^= self.s[2];
        self.s[0] ^= self.s[3];
        self.s[2] ^= t;
        self.s[3] = self.s[3].rotate_left(45);
        out
    }

    /// uniform in 0..n without modulo bias (Lemire's multiply and reject)
    pub fn below(&mut self, n: u64) -> u64 {
        assert!(n > 0, "below(0) has no value to draw");
        let mut m = (self.next_u64() as u128) * (n as u128);
        if (m as u64) < n {
            let floor = n.wrapping_neg() % n;
            while (m as u64) < floor {
                m = (self.next_u64() as u128) * (n as u128);
            }
        }
        (m >> 64) as u64
    }

    /// uniform in [0, 1) with 53 random bits
    pub fn next_f64(&mut self) -> f64 {
        (self.next_u64() >> 11) as f64 * (1.0 / (1u64 << 53) as f64)
    }

    /// Fisher-Yates, from the last element down
    pub fn shuffle<T>(&mut self, items: &mut [T]) {
        for i in (1..items.len()).rev() {
            let j = self.below(i as u64 + 1) as usize;
            items.swap(i, j);
        }
    }

    /// 0..n in a seeded order
    pub fn permutation(&mut self, n: usize) -> Vec<u32> {
        let mut order: Vec<u32> = (0..n as u32).collect();
        self.shuffle(&mut order);
        order
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stream_is_pinned() {
        let mut a = SeededRng::from_seed_str("themis");
        let mut b = SeededRng::from_seed_str("themis");
        let first: Vec<u64> = (0..3).map(|_| a.next_u64()).collect();
        assert_eq!(first, (0..3).map(|_| b.next_u64()).collect::<Vec<_>>());
        assert_ne!(first, (0..3).map(|_| SeededRng::from_seed_str("other").next_u64()).collect::<Vec<_>>());
        let mut c = SeededRng::from_seed_str("themis");
        assert_eq!(c.next_u64(), PINNED[0]);
        assert_eq!(c.next_u64(), PINNED[1]);
    }

    // the same two draws from a Python transcription of xoshiro256** over sha256("themis")
    const PINNED: [u64; 2] = [8799991886570751931, 11790141537807897455];

    #[test]
    fn draws_stay_in_range_and_permute() {
        let mut r = SeededRng::from_seed_str("range");
        for n in [1u64, 2, 3, 7, 1000, u64::MAX] {
            for _ in 0..200 {
                assert!(r.below(n) < n);
            }
        }
        let x = r.next_f64();
        assert!((0.0..1.0).contains(&x));
        let mut p = SeededRng::from_seed_str("perm").permutation(1000);
        p.sort_unstable();
        assert_eq!(p, (0..1000).collect::<Vec<u32>>());
    }
}
