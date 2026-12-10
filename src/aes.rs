pub(crate) type Block = [u8; 16];

#[cfg(not(all(target_arch = "x86_64", target_feature = "aes")))]
const BATCH: usize = if cfg!(target_feature = "avx2") { 16 } else { 1 };

#[cfg(not(all(target_arch = "x86_64", target_feature = "aes")))]
pub(crate) struct Aes128(soft::Aes);

#[cfg(not(all(target_arch = "x86_64", target_feature = "aes")))]
impl Aes128 {
    pub(crate) fn new(key: &[u8; 16]) -> Self {
        Self(soft::Aes::new_128(key))
    }

    pub(crate) fn encrypt_blocks(&self, blocks: &mut [Block]) {
        let mut chunks = blocks.chunks_exact_mut(BATCH);
        for chunk in &mut chunks {
            self.0.encrypt_many::<BATCH>(chunk.try_into().unwrap());
        }
        for block in chunks.into_remainder() {
            self.0.encrypt(block);
        }
    }
}

#[cfg(all(target_arch = "x86_64", target_feature = "aes"))]
pub(crate) use ni::Aes128;

#[cfg(all(target_arch = "x86_64", target_feature = "aes"))]
#[allow(unsafe_code)]
mod ni {
    use super::{Block, soft};
    use core::arch::x86_64::{
        __m128i, _mm_aesenc_si128, _mm_aesenclast_si128, _mm_cvtsi128_si64, _mm_set_epi32,
        _mm_set_epi64x, _mm_unpackhi_epi64, _mm_xor_si128,
    };

    const LANES: usize = 8;

    pub(crate) struct Aes128 {
        round_keys: [[u32; 4]; 11],
    }

    impl Aes128 {
        pub(crate) fn new(key: &[u8; 16]) -> Self {
            let schedule = soft::Aes::new_128(key);
            Self {
                round_keys: core::array::from_fn(|i| schedule.round_key_words()[i]),
            }
        }

        pub(crate) fn encrypt_blocks(&self, blocks: &mut [Block]) {
            unsafe { encrypt_blocks(&self.round_keys, blocks) }
        }
    }

    #[target_feature(enable = "aes,sse2")]
    fn load(block: &Block) -> __m128i {
        let (lo, hi) = block.split_at(8);
        _mm_set_epi64x(
            i64::from_le_bytes(hi.try_into().unwrap()),
            i64::from_le_bytes(lo.try_into().unwrap()),
        )
    }

    #[target_feature(enable = "aes,sse2")]
    fn store(value: __m128i, block: &mut Block) {
        let lo = _mm_cvtsi128_si64(value);
        let hi = _mm_cvtsi128_si64(_mm_unpackhi_epi64(value, value));
        block[..8].copy_from_slice(&lo.to_le_bytes());
        block[8..].copy_from_slice(&hi.to_le_bytes());
    }

    #[target_feature(enable = "aes,sse2")]
    fn encrypt_blocks(words: &[[u32; 4]; 11], blocks: &mut [Block]) {
        let keys: [__m128i; 11] = core::array::from_fn(|i| {
            let [a, b, c, d] = words[i].map(|w| w as i32);
            _mm_set_epi32(d, c, b, a)
        });
        let mut chunks = blocks.chunks_exact_mut(LANES);
        for chunk in &mut chunks {
            let mut state = [keys[0]; LANES];
            for (lane, block) in state.iter_mut().zip(chunk.iter()) {
                *lane = _mm_xor_si128(load(block), keys[0]);
            }
            for key in &keys[1..10] {
                for lane in &mut state {
                    *lane = _mm_aesenc_si128(*lane, *key);
                }
            }
            for (lane, block) in state.iter().zip(chunk.iter_mut()) {
                store(_mm_aesenclast_si128(*lane, keys[10]), block);
            }
        }
        for block in chunks.into_remainder() {
            let mut lane = _mm_xor_si128(load(block), keys[0]);
            for key in &keys[1..10] {
                lane = _mm_aesenc_si128(lane, *key);
            }
            store(_mm_aesenclast_si128(lane, keys[10]), block);
        }
    }
}

#[cfg(test)]
pub(crate) struct Aes256(soft::Aes);

#[cfg(test)]
impl Aes256 {
    pub(crate) fn new(key: &[u8; 32]) -> Self {
        Self(soft::Aes::new_256(key))
    }

    pub(crate) fn encrypt(&self, block: &mut Block) {
        self.0.encrypt(block);
    }
}

mod soft {
    #![cfg_attr(
        all(target_arch = "x86_64", target_feature = "aes", not(test)),
        allow(dead_code)
    )]

    use super::Block;

    const fn gf_mul(mut a: u8, mut b: u8) -> u8 {
        let mut product = 0;
        while b != 0 {
            if b & 1 != 0 {
                product ^= a;
            }
            a = (a << 1) ^ if a & 0x80 != 0 { 0x1b } else { 0 };
            b >>= 1;
        }
        product
    }

    const fn sbox() -> [u8; 256] {
        let mut table = [0u8; 256];
        let mut x = 0;
        while x < 256 {
            let mut inverse = 1u8;
            let mut i = 0;
            while i < 254 {
                inverse = gf_mul(inverse, x as u8);
                i += 1;
            }
            table[x] = inverse
                ^ inverse.rotate_left(1)
                ^ inverse.rotate_left(2)
                ^ inverse.rotate_left(3)
                ^ inverse.rotate_left(4)
                ^ 0x63;
            x += 1;
        }
        table
    }

    const SBOX: [u8; 256] = sbox();

    const fn t_table() -> [u32; 256] {
        let mut table = [0u32; 256];
        let mut x = 0;
        while x < 256 {
            let s = SBOX[x];
            table[x] = u32::from_le_bytes([gf_mul(s, 2), s, s, gf_mul(s, 3)]);
            x += 1;
        }
        table
    }

    const T: [u32; 256] = t_table();

    fn xtime(a: u8) -> u8 {
        (a << 1) ^ ((a >> 7) * 0x1b)
    }

    pub(crate) struct Aes {
        round_keys: [[u32; 4]; 15],
        rounds: usize,
    }

    impl Aes {
        pub(crate) fn new_128(key: &[u8; 16]) -> Self {
            Self::expand(key, 10)
        }

        #[cfg(test)]
        pub(crate) fn new_256(key: &[u8; 32]) -> Self {
            Self::expand(key, 14)
        }

        fn expand(key: &[u8], rounds: usize) -> Self {
            let nk = key.len() / 4;
            let total = 4 * (rounds + 1);
            let mut words = [[0u8; 4]; 60];
            for (word, bytes) in words.iter_mut().zip(key.chunks_exact(4)) {
                word.copy_from_slice(bytes);
            }
            let mut rcon = 1u8;
            for i in nk..total {
                let mut temp = words[i - 1];
                if i % nk == 0 {
                    temp.rotate_left(1);
                    temp = temp.map(|b| SBOX[b as usize]);
                    temp[0] ^= rcon;
                    rcon = xtime(rcon);
                } else if nk > 6 && i % nk == 4 {
                    temp = temp.map(|b| SBOX[b as usize]);
                }
                for j in 0..4 {
                    words[i][j] = words[i - nk][j] ^ temp[j];
                }
            }
            let mut round_keys = [[0u32; 4]; 15];
            for (round_key, chunk) in round_keys.iter_mut().zip(words[..total].chunks_exact(4)) {
                for (dst, word) in round_key.iter_mut().zip(chunk) {
                    *dst = u32::from_le_bytes(*word);
                }
            }
            Self { round_keys, rounds }
        }

        #[cfg(all(target_arch = "x86_64", target_feature = "aes"))]
        pub(crate) fn round_key_words(&self) -> &[[u32; 4]] {
            &self.round_keys[..=self.rounds]
        }

        pub(crate) fn encrypt(&self, block: &mut Block) {
            self.encrypt_many::<1>(core::array::from_mut(block));
        }

        pub(crate) fn encrypt_many<const W: usize>(&self, blocks: &mut [Block; W]) {
            let mut states: [[u32; 4]; W] = core::array::from_fn(|w| {
                core::array::from_fn(|c| {
                    u32::from_le_bytes(blocks[w][4 * c..4 * c + 4].try_into().unwrap())
                        ^ self.round_keys[0][c]
                })
            });
            for round_key in &self.round_keys[1..self.rounds] {
                for state in &mut states {
                    *state = core::array::from_fn(|c| {
                        T[byte(state[c], 0)]
                            ^ T[byte(state[(c + 1) % 4], 1)].rotate_left(8)
                            ^ T[byte(state[(c + 2) % 4], 2)].rotate_left(16)
                            ^ T[byte(state[(c + 3) % 4], 3)].rotate_left(24)
                            ^ round_key[c]
                    });
                }
            }
            let last = &self.round_keys[self.rounds];
            for (state, block) in states.iter().zip(blocks.iter_mut()) {
                for c in 0..4 {
                    let column = u32::from_le_bytes([
                        SBOX[byte(state[c], 0)],
                        SBOX[byte(state[(c + 1) % 4], 1)],
                        SBOX[byte(state[(c + 2) % 4], 2)],
                        SBOX[byte(state[(c + 3) % 4], 3)],
                    ]) ^ last[c];
                    block[4 * c..4 * c + 4].copy_from_slice(&column.to_le_bytes());
                }
            }
        }
    }

    fn byte(word: u32, index: u32) -> usize {
        (word >> (8 * index)) as u8 as usize
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::hex;

    const PLAINTEXT: &str = "00112233445566778899aabbccddeeff";

    #[test]
    fn soft_aes128_matches_fips197_c1() {
        let key: [u8; 16] = hex("000102030405060708090a0b0c0d0e0f").try_into().unwrap();
        let mut block: Block = hex(PLAINTEXT).try_into().unwrap();
        soft::Aes::new_128(&key).encrypt(&mut block);
        assert_eq!(block.to_vec(), hex("69c4e0d86a7b0430d8cdb78070b4c55a"));
    }

    #[test]
    fn aes128_matches_fips197_c1() {
        let key: [u8; 16] = hex("000102030405060708090a0b0c0d0e0f").try_into().unwrap();
        let mut blocks: [Block; 1] = [hex(PLAINTEXT).try_into().unwrap()];
        Aes128::new(&key).encrypt_blocks(&mut blocks);
        assert_eq!(blocks[0].to_vec(), hex("69c4e0d86a7b0430d8cdb78070b4c55a"));
    }

    #[test]
    fn aes128_batches_match_single_blocks() {
        let key: [u8; 16] = core::array::from_fn(|i| (7 * i + 3) as u8);
        let blocks: Vec<Block> = (0..19u8)
            .map(|n| core::array::from_fn(|i| n.wrapping_mul(31) ^ i as u8))
            .collect();
        let mut batched = blocks.clone();
        Aes128::new(&key).encrypt_blocks(&mut batched);
        let reference = soft::Aes::new_128(&key);
        for (block, got) in blocks.iter().zip(&batched) {
            let mut expected = *block;
            reference.encrypt(&mut expected);
            assert_eq!(got, &expected);
        }
    }

    #[test]
    fn soft_aes256_matches_fips197_c3() {
        let key: [u8; 32] = hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
            .try_into()
            .unwrap();
        let mut block: Block = hex(PLAINTEXT).try_into().unwrap();
        soft::Aes::new_256(&key).encrypt(&mut block);
        assert_eq!(block.to_vec(), hex("8ea2b7ca516745bfeafc49904b496089"));
    }
}
