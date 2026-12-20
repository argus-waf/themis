//! numpy's `Generator(PCG64(SeedSequence(seed)))`, its bounded integer draws and its pairwise sum, in plain integer
//! and float steps - the v10 scorer draws its bootstraps this way, so its intervals can be matched bit for bit. Cut
//! against numpy 2.5.3 and frozen here as Themis's own spec, since numpy does not promise its streams stay the same

const PCG_MULT: u128 = 0x2360_ED05_1FC6_5DA4_4385_DF64_9FCC_F645;
const INIT_A: u32 = 0x43B0_D7E5;
const MULT_A: u32 = 0x931E_8875;
const INIT_B: u32 = 0x8B51_F9DD;
const MULT_B: u32 = 0x58F3_8DED;
const MIX_L: u32 = 0xCA01_F9DD;
const MIX_R: u32 = 0x4973_F715;
const POOL: usize = 4;

/// what a v10 scorer seeds a generator with - an integer, or a string's bytes passed as a uint8 array
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NumpySeed<'a> {
    Int(u128),
    Bytes(&'a [u8]),
}

fn entropy(seed: NumpySeed<'_>) -> Vec<u32> {
    match seed {
        NumpySeed::Bytes(b) => b.iter().map(|&x| x as u32).collect(),
        NumpySeed::Int(0) => vec![0],
        NumpySeed::Int(mut n) => {
            let mut out = Vec::new();
            while n > 0 {
                out.push(n as u32);
                n >>= 32;
            }
            out
        }
    }
}

fn hashmix(value: u32, hash: &mut u32) -> u32 {
    let mut v = value ^ *hash;
    *hash = hash.wrapping_mul(MULT_A);
    v = v.wrapping_mul(*hash);
    v ^ (v >> 16)
}

fn mix(x: u32, y: u32) -> u32 {
    let r = MIX_L.wrapping_mul(x).wrapping_sub(MIX_R.wrapping_mul(y));
    r ^ (r >> 16)
}

/// `SeedSequence(seed).generate_state(words, np.uint32)`
pub fn seed_state(seed: NumpySeed<'_>, words: usize) -> Vec<u32> {
    let e = entropy(seed);
    let mut hash = INIT_A;
    let mut pool = [0u32; POOL];
    for (i, slot) in pool.iter_mut().enumerate() {
        *slot = hashmix(e.get(i).copied().unwrap_or(0), &mut hash);
    }
    for src in 0..POOL {
        for dst in 0..POOL {
            if src != dst {
                let h = hashmix(pool[src], &mut hash);
                pool[dst] = mix(pool[dst], h);
            }
        }
    }
    for &word in e.iter().skip(POOL) {
        for slot in pool.iter_mut() {
            *slot = mix(*slot, hashmix(word, &mut hash));
        }
    }
    let mut h = INIT_B;
    (0..words)
        .map(|i| {
            let mut v = pool[i % POOL] ^ h;
            h = h.wrapping_mul(MULT_B);
            v = v.wrapping_mul(h);
            v ^ (v >> 16)
        })
        .collect()
}

/// PCG64 (XSL-RR 128/64) seeded as numpy seeds it, giving 32-bit draws as the low then the high half of one 64-bit
/// output - the spare half carries over between calls, as numpy's does
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NumpyRng {
    state: u128,
    inc: u128,
    half: Option<u32>,
}

impl NumpyRng {
    pub fn new(seed: NumpySeed<'_>) -> Self {
        let w = seed_state(seed, 8);
        let word = |i: usize| w[2 * i] as u64 | (w[2 * i + 1] as u64) << 32;
        let initstate = (word(0) as u128) << 64 | word(1) as u128;
        let initseq = (word(2) as u128) << 64 | word(3) as u128;
        let mut rng = NumpyRng { state: 0, inc: initseq << 1 | 1, half: None };
        rng.step();
        rng.state = rng.state.wrapping_add(initstate);
        rng.step();
        rng
    }

    pub fn from_int(seed: u128) -> Self {
        Self::new(NumpySeed::Int(seed))
    }

    pub fn from_bytes(seed: &[u8]) -> Self {
        Self::new(NumpySeed::Bytes(seed))
    }

    fn step(&mut self) {
        self.state = self.state.wrapping_mul(PCG_MULT).wrapping_add(self.inc);
    }

    /// `bit_generator.random_raw()`
    pub fn next_u64(&mut self) -> u64 {
        self.step();
        let s = self.state;
        let x = ((s >> 64) as u64) ^ (s as u64);
        x.rotate_right((s >> 122) as u32)
    }

    pub fn next_u32(&mut self) -> u32 {
        if let Some(v) = self.half.take() {
            return v;
        }
        let v = self.next_u64();
        self.half = Some((v >> 32) as u32);
        v as u32
    }

    /// one draw in 0..n - `integers(0, n)` for 1 <= n <= 2^32, by Lemire's method on 32-bit draws. n = 1 draws
    /// nothing, as in numpy
    pub fn bounded(&mut self, n: u64) -> u64 {
        assert!((1..=1u64 << 32).contains(&n), "a bounded draw covers 1 <= n <= 2^32, not {n}");
        if n == 1 {
            return 0;
        }
        if n == 1 << 32 {
            return self.next_u32() as u64;
        }
        let mut m = self.next_u32() as u64 * n;
        let mut left = m as u32;
        if (left as u64) < n {
            let threshold = ((u32::MAX as u64 - (n - 1)) % n) as u32;
            while left < threshold {
                m = self.next_u32() as u64 * n;
                left = m as u32;
            }
        }
        m >> 32
    }

    /// `integers(0, n, size)` - an array of any shape is filled row-major, so a (rows, k) draw is rows * k of these
    pub fn integers(&mut self, n: u64, size: usize) -> Vec<u64> {
        (0..size).map(|_| self.bounded(n)).collect()
    }
}

/// numpy's sum of a contiguous float64 array - pairwise in blocks of 128 with eight accumulators, so it differs from
/// a left-to-right sum in the last digits
pub fn pairwise_sum(values: &[f64]) -> f64 {
    let n = values.len();
    if n < 8 {
        return values.iter().fold(0.0, |acc, &x| acc + x);
    }
    if n <= 128 {
        let mut r = [0.0f64; 8];
        r.copy_from_slice(&values[..8]);
        let whole = n - n % 8;
        let mut i = 8;
        while i < whole {
            for (k, acc) in r.iter_mut().enumerate() {
                *acc += values[i + k];
            }
            i += 8;
        }
        let mut res = ((r[0] + r[1]) + (r[2] + r[3])) + ((r[4] + r[5]) + (r[6] + r[7]));
        for &x in &values[whole..] {
            res += x;
        }
        return res;
    }
    let mut half = n / 2;
    half -= half % 8;
    pairwise_sum(&values[..half]) + pairwise_sum(&values[half..])
}

#[cfg(test)]
mod tests {
    use super::*;

    // every number below is numpy 2.5.3's own output in waf-ml-engine's venv - SeedSequence(seed).generate_state(8),
    // PCG64(seed).random_raw(3) and default_rng(seed).integers(0, n, size=5)
    struct Pin {
        seed: NumpySeed<'static>,
        state: [u32; 8],
        raw: [u64; 3],
        ints: [(u64, [u64; 5]); 8],
        mixed: [[u64; 3]; 2],
    }

    const PINS: [Pin; 4] = [
        Pin {
            seed: NumpySeed::Int(0),
            state: [2968811710, 3677149159, 745650761, 2884920346, 2642120001, 549907821, 574372308, 742431198],
            raw: [11749869230777074271, 4976686463289251617, 755828109848996024],
            ints: [
                (2, [1, 1, 1, 0, 0]),
                (7, [5, 4, 3, 1, 2]),
                (259, [220, 164, 132, 69, 79]),
                (446, [379, 284, 227, 120, 137]),
                (1000, [850, 636, 511, 269, 307]),
                (18482, [15721, 11772, 9446, 4986, 5689]),
                (2147483659, [1826701624, 1367864814, 579362558, 87989972, 1746484548]),
                (4294967296, [3653403231, 2735729615, 2195314465, 1158725112, 1322117304]),
            ],
            mixed: [[379, 284, 227], [166, 189, 25]],
        },
        Pin {
            seed: NumpySeed::Int((1 << 40) + 7),
            state: [238885397, 226915041, 1322230113, 2599373530, 2212210947, 2577144891, 231252758, 1082730460],
            raw: [15307346044642009514, 4709548916763817589, 2836937976252648324],
            ints: [
                (2, [0, 1, 1, 0, 0]),
                (7, [1, 5, 4, 1, 0]),
                (259, [53, 214, 157, 66, 4]),
                (446, [92, 370, 271, 113, 7]),
                (1000, [206, 829, 609, 255, 17]),
                (18482, [3816, 15336, 11264, 4718, 314]),
                (2147483659, [1448487489, 1900927037, 1586648370, 202923124, 1052257149]),
                (4294967296, [886972842, 3564019232, 2617800309, 1096527305, 73059204]),
            ],
            mixed: [[92, 370, 271], [157, 10, 94]],
        },
        Pin {
            seed: NumpySeed::Bytes(b"v9-placed-eval-2026-10-27/boot/eval"),
            state: [2670679355, 316417823, 2237196091, 2505554183, 443523723, 1150108910, 402210330, 1367958281],
            raw: [9811250706002677350, 5414790264223387744, 8153239948770489414],
            ints: [
                (2, [1, 1, 0, 0, 0]),
                (7, [6, 3, 3, 2, 0]),
                (259, [240, 137, 121, 76, 35]),
                (446, [413, 237, 209, 130, 60]),
                (1000, [928, 531, 469, 293, 136]),
                (18482, [17152, 9830, 8683, 5425, 2526]),
                (2147483659, [1142179913, 293509668, 599402177, 514894155, 2064909738]),
                (4294967296, [3986099814, 2284359816, 2017939552, 1260729102, 587019334]),
            ],
            mixed: [[413, 237, 209], [181, 84, 272]],
        },
        Pin {
            seed: NumpySeed::Bytes(b"v9-placed-eval-2026-10-27/boot-carrier-free/twin"),
            state: [111624828, 2380108379, 600330203, 1447061270, 2131133021, 388728701, 2542808675, 3982096607],
            raw: [3253649170715274093, 7709500562334706564, 15467568491490017420],
            ints: [
                (2, [1, 0, 0, 0, 1]),
                (7, [4, 1, 1, 2, 4]),
                (259, [166, 45, 46, 108, 164]),
                (446, [286, 78, 79, 186, 282]),
                (1000, [641, 176, 178, 417, 633]),
                (18482, [11856, 3259, 3294, 7724, 11716]),
                (2147483659, [1377646013, 378774616, 382809539, 897503993, 1361363020]),
                (4294967296, [2755292013, 757549230, 765619076, 1795007978, 2722726028]),
            ],
            mixed: [[286, 78, 79], [257, 391, 517]],
        },
    ];

    #[test]
    fn draws_match_numpy() {
        for pin in &PINS {
            assert_eq!(seed_state(pin.seed, 8), pin.state, "{:?}", pin.seed);
            let mut raw = NumpyRng::new(pin.seed);
            assert_eq!([raw.next_u64(), raw.next_u64(), raw.next_u64()], pin.raw, "{:?}", pin.seed);
            for (n, want) in pin.ints {
                assert_eq!(NumpyRng::new(pin.seed).integers(n, 5), want, "{:?} n {n}", pin.seed);
            }
            // integers(0, 446, 3), (0, 1, 2), (0, 617, 3) on one generator - the 1s draw nothing and the spare half
            // carries across the calls
            let mut g = NumpyRng::new(pin.seed);
            assert_eq!(g.integers(446, 3), pin.mixed[0]);
            assert_eq!(g.integers(1, 2), [0, 0]);
            assert_eq!(g.integers(617, 3), pin.mixed[1]);
        }
    }

    #[test]
    fn int_seeds_split_into_words_low_first() {
        assert_eq!(entropy(NumpySeed::Int(0)), [0]);
        assert_eq!(entropy(NumpySeed::Int((1 << 40) + 7)), [7, 256]);
        assert_eq!(entropy(NumpySeed::Bytes(b"ab")), [97, 98]);
        assert_eq!(seed_state(NumpySeed::Int(1), 8)[0], 1835504127);
        assert_eq!(seed_state(NumpySeed::Int(42), 8)[7], 862288241);
    }

    // np.sum over x_i = ((7919 i) % 1009 + 1) / (1 + ((i % 13) - 1) 0.835), as bits
    #[test]
    fn pairwise_sum_matches_numpy() {
        let pins: [(usize, u64); 9] = [
            (1, 0x4018_3e0f_83e0_f83d),
            (7, 0x4099_a370_fb05_8d8d),
            (8, 0x409c_1a63_c6a1_06f2),
            (9, 0x409d_eaf6_61d6_524e),
            (100, 0x40d4_e87d_7483_c4b7),
            (128, 0x40db_2b45_2d5d_5e5a),
            (129, 0x40db_3b3b_9825_3d7e),
            (1000, 0x4115_5f74_fc01_30ec),
            (10472, 0x414d_43a9_fad6_3c6e),
        ];
        for (n, bits) in pins {
            let x: Vec<f64> =
                (0..n).map(|i| ((i * 7919) % 1009 + 1) as f64 / (1.0 + ((i % 13) as f64 - 1.0) * 0.835)).collect();
            assert_eq!(pairwise_sum(&x).to_bits(), bits, "n {n}");
        }
        assert_eq!(pairwise_sum(&[]), 0.0);
    }
}
