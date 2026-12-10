pub(crate) type Block = [u8; 16];

pub(crate) struct Aes128(soft::Aes);

impl Aes128 {
    pub(crate) fn new(key: &[u8; 16]) -> Self {
        Self(soft::Aes::new_128(key))
    }

    pub(crate) fn encrypt_blocks(&self, blocks: &mut [Block]) {
        for block in blocks {
            self.0.encrypt(block);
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

    fn xtime(a: u8) -> u8 {
        (a << 1) ^ ((a >> 7) * 0x1b)
    }

    pub(crate) struct Aes {
        round_keys: [Block; 15],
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
            let mut round_keys = [[0u8; 16]; 15];
            for (round_key, chunk) in round_keys.iter_mut().zip(words[..total].chunks_exact(4)) {
                for (dst, word) in round_key.chunks_exact_mut(4).zip(chunk) {
                    dst.copy_from_slice(word);
                }
            }
            Self { round_keys, rounds }
        }

        pub(crate) fn encrypt(&self, block: &mut Block) {
            add_round_key(block, &self.round_keys[0]);
            for round_key in &self.round_keys[1..self.rounds] {
                sub_bytes_shift_rows(block);
                mix_columns(block);
                add_round_key(block, round_key);
            }
            sub_bytes_shift_rows(block);
            add_round_key(block, &self.round_keys[self.rounds]);
        }
    }

    fn add_round_key(block: &mut Block, round_key: &Block) {
        for (b, k) in block.iter_mut().zip(round_key) {
            *b ^= k;
        }
    }

    fn sub_bytes_shift_rows(block: &mut Block) {
        let old = *block;
        for column in 0..4 {
            for row in 0..4 {
                block[row + 4 * column] = SBOX[old[row + 4 * ((column + row) % 4)] as usize];
            }
        }
    }

    fn mix_columns(block: &mut Block) {
        for column in block.chunks_exact_mut(4) {
            let [a0, a1, a2, a3] = [column[0], column[1], column[2], column[3]];
            let all = a0 ^ a1 ^ a2 ^ a3;
            column[0] ^= all ^ xtime(a0 ^ a1);
            column[1] ^= all ^ xtime(a1 ^ a2);
            column[2] ^= all ^ xtime(a2 ^ a3);
            column[3] ^= all ^ xtime(a3 ^ a0);
        }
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
        let key: [u8; 32] =
            hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
                .try_into()
                .unwrap();
        let mut block: Block = hex(PLAINTEXT).try_into().unwrap();
        soft::Aes::new_256(&key).encrypt(&mut block);
        assert_eq!(block.to_vec(), hex("8ea2b7ca516745bfeafc49904b496089"));
    }
}
