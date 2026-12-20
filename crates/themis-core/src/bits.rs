/// a fixed-length bitset - row i is bit i % 8 of byte i / 8 when written out, least significant bit first
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct Bits {
    words: Vec<u64>,
    len: usize,
}

impl Bits {
    pub fn new(len: usize) -> Self {
        Bits { words: vec![0; len.div_ceil(64)], len }
    }

    pub fn ones(len: usize) -> Self {
        let mut b = Bits { words: vec![u64::MAX; len.div_ceil(64)], len };
        b.clear_tail();
        b
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn get(&self, i: usize) -> bool {
        assert!(i < self.len, "bit {i} of {}", self.len);
        self.words[i / 64] >> (i % 64) & 1 == 1
    }

    pub fn set(&mut self, i: usize, on: bool) {
        assert!(i < self.len, "bit {i} of {}", self.len);
        let mask = 1u64 << (i % 64);
        if on {
            self.words[i / 64] |= mask;
        } else {
            self.words[i / 64] &= !mask;
        }
    }

    pub fn count_ones(&self) -> usize {
        self.words.iter().map(|w| w.count_ones() as usize).sum()
    }

    pub fn all(&self) -> bool {
        self.count_ones() == self.len
    }

    pub fn iter(&self) -> impl ExactSizeIterator<Item = bool> + '_ {
        (0..self.len).map(move |i| self.get(i))
    }

    pub fn iter_ones(&self) -> impl Iterator<Item = usize> + '_ {
        self.words.iter().enumerate().flat_map(|(w, &word)| {
            let mut left = word;
            std::iter::from_fn(move || {
                if left == 0 {
                    return None;
                }
                let bit = left.trailing_zeros() as usize;
                left &= left - 1;
                Some(w * 64 + bit)
            })
        })
    }

    pub fn and(&self, other: &Bits) -> Bits {
        assert_eq!(self.len, other.len);
        Bits { words: self.words.iter().zip(&other.words).map(|(a, b)| a & b).collect(), len: self.len }
    }

    pub fn or(&self, other: &Bits) -> Bits {
        assert_eq!(self.len, other.len);
        Bits { words: self.words.iter().zip(&other.words).map(|(a, b)| a | b).collect(), len: self.len }
    }

    pub fn not(&self) -> Bits {
        let mut b = Bits { words: self.words.iter().map(|w| !w).collect(), len: self.len };
        b.clear_tail();
        b
    }

    /// little-endian bytes, ceil(len / 8) of them
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out: Vec<u8> = self.words.iter().flat_map(|w| w.to_le_bytes()).collect();
        out.truncate(self.len.div_ceil(8));
        out
    }

    pub fn from_bytes(len: usize, bytes: &[u8]) -> Option<Bits> {
        if bytes.len() != len.div_ceil(8) {
            return None;
        }
        let mut words = vec![0u64; len.div_ceil(64)];
        for (i, &byte) in bytes.iter().enumerate() {
            words[i / 8] |= (byte as u64) << (8 * (i % 8));
        }
        let b = Bits { words, len };
        let mut clean = b.clone();
        clean.clear_tail();
        (clean == b).then_some(b)
    }

    fn clear_tail(&mut self) {
        let used = self.len % 64;
        if used != 0
            && let Some(last) = self.words.last_mut()
        {
            *last &= (1u64 << used) - 1;
        }
    }
}

impl FromIterator<bool> for Bits {
    fn from_iter<T: IntoIterator<Item = bool>>(iter: T) -> Self {
        let mut words = Vec::new();
        let mut len = 0;
        for on in iter {
            if len % 64 == 0 {
                words.push(0);
            }
            if on {
                *words.last_mut().unwrap() |= 1 << (len % 64);
            }
            len += 1;
        }
        Bits { words, len }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bytes_round_trip_and_tail_is_checked() {
        let b: Bits = (0..70).map(|i| i % 3 == 0 || i == 69).collect();
        assert_eq!(b.len(), 70);
        let bytes = b.to_bytes();
        assert_eq!(bytes.len(), 9);
        assert_eq!(bytes[0], 0b0100_1001);
        assert_eq!(Bits::from_bytes(70, &bytes), Some(b.clone()));
        let mut dirty = bytes.clone();
        dirty[8] |= 0x80;
        assert_eq!(Bits::from_bytes(70, &dirty), None);
        assert_eq!(
            b.iter_ones().collect::<Vec<_>>(),
            b.iter().enumerate().filter(|(_, x)| *x).map(|(i, _)| i).collect::<Vec<_>>()
        );
    }

    #[test]
    fn ones_and_logic() {
        let all = Bits::ones(65);
        assert_eq!(all.count_ones(), 65);
        assert!(all.all());
        assert_eq!(all.not().count_ones(), 0);
        let mut some = Bits::new(65);
        some.set(64, true);
        assert_eq!(all.and(&some).count_ones(), 1);
        assert_eq!(some.or(&Bits::new(65)), some);
    }
}
