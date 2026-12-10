const ROUND_CONSTANTS: [u64; 24] = [
    0x0000000000000001,
    0x0000000000008082,
    0x800000000000808a,
    0x8000000080008000,
    0x000000000000808b,
    0x0000000080000001,
    0x8000000080008081,
    0x8000000000008009,
    0x000000000000008a,
    0x0000000000000088,
    0x0000000080008009,
    0x000000008000000a,
    0x000000008000808b,
    0x800000000000008b,
    0x8000000000008089,
    0x8000000000008003,
    0x8000000000008002,
    0x8000000000000080,
    0x000000000000800a,
    0x800000008000000a,
    0x8000000080008081,
    0x8000000000008080,
    0x0000000080000001,
    0x8000000080008008,
];

const RHO: [u32; 24] = [
    1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
];

const PI: [usize; 24] = [
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
];

fn keccak_f1600(a: &mut [u64; 25]) {
    for rc in ROUND_CONSTANTS {
        let mut c = [0u64; 5];
        for x in 0..5 {
            c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
        }
        for x in 0..5 {
            let d = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
            for y in 0..5 {
                a[5 * y + x] ^= d;
            }
        }
        let mut last = a[1];
        for i in 0..24 {
            let next = a[PI[i]];
            a[PI[i]] = last.rotate_left(RHO[i]);
            last = next;
        }
        for y in 0..5 {
            let row = [
                a[5 * y],
                a[5 * y + 1],
                a[5 * y + 2],
                a[5 * y + 3],
                a[5 * y + 4],
            ];
            for x in 0..5 {
                a[5 * y + x] = row[x] ^ (!row[(x + 1) % 5] & row[(x + 2) % 5]);
            }
        }
        a[0] ^= rc;
    }
}

#[cfg(not(all(target_arch = "x86_64", target_feature = "avx2")))]
pub(crate) fn shake128_x4(inputs: [&[u8]; 4], outputs: [&mut [u8]; 4]) {
    for (input, output) in inputs.into_iter().zip(outputs) {
        Shake128::digest(output, &[input]);
    }
}

#[cfg(all(target_arch = "x86_64", target_feature = "avx2"))]
pub(crate) use x4::shake128_x4;

#[cfg(all(target_arch = "x86_64", target_feature = "avx2"))]
#[allow(unsafe_code)]
mod x4 {
    use super::ROUND_CONSTANTS;
    use core::arch::x86_64::{
        __m256i, _mm256_andnot_si256, _mm256_extract_epi64, _mm256_or_si256, _mm256_set_epi64x,
        _mm256_set1_epi64x, _mm256_setzero_si256, _mm256_slli_epi64, _mm256_srli_epi64,
        _mm256_xor_si256,
    };

    const RATE: usize = 168;
    const RATE_LANES: usize = RATE / 8;

    pub(crate) fn shake128_x4(inputs: [&[u8]; 4], outputs: [&mut [u8]; 4]) {
        unsafe { shake128_x4_avx2(inputs, outputs) }
    }

    macro_rules! rotl {
        ($x:expr, $n:literal) => {
            _mm256_or_si256(
                _mm256_slli_epi64::<$n>($x),
                _mm256_srli_epi64::<{ 64 - $n }>($x),
            )
        };
    }

    macro_rules! rho_pi {
        ($a:ident, $last:ident, $($pi:literal $rho:literal),*) => {
            $(
                let next = $a[$pi];
                $a[$pi] = rotl!($last, $rho);
                $last = next;
            )*
        };
    }

    #[target_feature(enable = "avx2")]
    fn permute(a: &mut [__m256i; 25]) {
        for rc in ROUND_CONSTANTS {
            let mut c = [_mm256_setzero_si256(); 5];
            for x in 0..5 {
                c[x] = _mm256_xor_si256(
                    _mm256_xor_si256(
                        _mm256_xor_si256(a[x], a[x + 5]),
                        _mm256_xor_si256(a[x + 10], a[x + 15]),
                    ),
                    a[x + 20],
                );
            }
            for x in 0..5 {
                let d = _mm256_xor_si256(c[(x + 4) % 5], rotl!(c[(x + 1) % 5], 1));
                for y in 0..5 {
                    a[5 * y + x] = _mm256_xor_si256(a[5 * y + x], d);
                }
            }
            let mut last = a[1];
            rho_pi!(a, last,
                10 1, 7 3, 11 6, 17 10, 18 15, 3 21, 5 28, 16 36, 8 45, 21 55, 24 2, 4 14,
                15 27, 23 41, 19 56, 13 8, 12 25, 2 43, 20 62, 14 18, 22 39, 9 61, 6 20, 1 44);
            let _ = last;
            for y in 0..5 {
                let row = [
                    a[5 * y],
                    a[5 * y + 1],
                    a[5 * y + 2],
                    a[5 * y + 3],
                    a[5 * y + 4],
                ];
                for x in 0..5 {
                    a[5 * y + x] = _mm256_xor_si256(
                        row[x],
                        _mm256_andnot_si256(row[(x + 1) % 5], row[(x + 2) % 5]),
                    );
                }
            }
            a[0] = _mm256_xor_si256(a[0], _mm256_set1_epi64x(rc as i64));
        }
    }

    #[target_feature(enable = "avx2")]
    fn lanes(value: __m256i) -> [u64; 4] {
        [
            _mm256_extract_epi64::<0>(value) as u64,
            _mm256_extract_epi64::<1>(value) as u64,
            _mm256_extract_epi64::<2>(value) as u64,
            _mm256_extract_epi64::<3>(value) as u64,
        ]
    }

    #[target_feature(enable = "avx2")]
    fn shake128_x4_avx2(inputs: [&[u8]; 4], mut outputs: [&mut [u8]; 4]) {
        let mut words = [[0u64; 4]; RATE_LANES];
        for (w, input) in inputs.iter().enumerate() {
            let mut block = [0u8; RATE];
            block[..input.len()].copy_from_slice(input);
            block[input.len()] ^= 0x1f;
            block[RATE - 1] ^= 0x80;
            for (word, bytes) in words.iter_mut().zip(block.chunks_exact(8)) {
                word[w] = u64::from_le_bytes(bytes.try_into().unwrap());
            }
        }
        let mut state = [_mm256_setzero_si256(); 25];
        for (lane, word) in state.iter_mut().zip(words) {
            *lane = _mm256_set_epi64x(
                word[3] as i64,
                word[2] as i64,
                word[1] as i64,
                word[0] as i64,
            );
        }
        permute(&mut state);
        let len = outputs[0].len();
        let mut offset = 0;
        loop {
            let take = (len - offset).min(RATE);
            let mut blocks = [[0u8; RATE]; 4];
            for (i, lane) in state[..RATE_LANES].iter().enumerate() {
                for (block, word) in blocks.iter_mut().zip(lanes(*lane)) {
                    block[8 * i..8 * i + 8].copy_from_slice(&word.to_le_bytes());
                }
            }
            for (output, block) in outputs.iter_mut().zip(&blocks) {
                output[offset..offset + take].copy_from_slice(&block[..take]);
            }
            offset += take;
            if offset == len {
                break;
            }
            permute(&mut state);
        }
    }
}

pub(crate) trait Xof {
    fn digest(out: &mut [u8], inputs: &[&[u8]]);
}

pub(crate) struct Sponge<const RATE: usize, const PAD: u8> {
    state: [u64; 25],
    block: [u8; RATE],
    pos: usize,
}

pub(crate) type Shake128 = Sponge<168, 0x1f>;
pub(crate) type Shake256 = Sponge<136, 0x1f>;
#[cfg(test)]
pub(crate) type Sha3_256 = Sponge<136, 0x06>;

pub(crate) struct Reader<const RATE: usize> {
    state: [u64; 25],
    block: [u8; RATE],
    pos: usize,
}

impl<const RATE: usize, const PAD: u8> Sponge<RATE, PAD> {
    pub(crate) fn new() -> Self {
        Self {
            state: [0; 25],
            block: [0; RATE],
            pos: 0,
        }
    }

    pub(crate) fn absorb(&mut self, mut data: &[u8]) {
        while !data.is_empty() {
            let take = (RATE - self.pos).min(data.len());
            self.block[self.pos..self.pos + take].copy_from_slice(&data[..take]);
            self.pos += take;
            data = &data[take..];
            if self.pos == RATE {
                self.absorb_block();
            }
        }
    }

    fn absorb_block(&mut self) {
        for (lane, bytes) in self.state.iter_mut().zip(self.block.chunks_exact(8)) {
            *lane ^= u64::from_le_bytes(bytes.try_into().unwrap());
        }
        keccak_f1600(&mut self.state);
        self.pos = 0;
    }

    pub(crate) fn finalize(mut self) -> Reader<RATE> {
        self.block[self.pos..].fill(0);
        self.block[self.pos] ^= PAD;
        self.block[RATE - 1] ^= 0x80;
        self.absorb_block();
        let mut reader = Reader {
            state: self.state,
            block: self.block,
            pos: 0,
        };
        reader.serialize();
        reader
    }
}

impl<const RATE: usize, const PAD: u8> Xof for Sponge<RATE, PAD> {
    fn digest(out: &mut [u8], inputs: &[&[u8]]) {
        let mut sponge = Self::new();
        for input in inputs {
            sponge.absorb(input);
        }
        sponge.finalize().squeeze(out);
    }
}

impl<const RATE: usize> Reader<RATE> {
    fn serialize(&mut self) {
        for (bytes, lane) in self.block.chunks_exact_mut(8).zip(self.state.iter()) {
            bytes.copy_from_slice(&lane.to_le_bytes());
        }
        self.pos = 0;
    }

    pub(crate) fn squeeze(&mut self, mut out: &mut [u8]) {
        while !out.is_empty() {
            if self.pos == RATE {
                keccak_f1600(&mut self.state);
                self.serialize();
            }
            let take = (RATE - self.pos).min(out.len());
            let (head, tail) = out.split_at_mut(take);
            head.copy_from_slice(&self.block[self.pos..self.pos + take]);
            self.pos += take;
            out = tail;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::hex;

    fn message() -> Vec<u8> {
        (0..300).map(|i| (i % 251) as u8).collect()
    }

    #[test]
    fn shake128_empty_input() {
        let mut out = [0u8; 32];
        Shake128::digest(&mut out, &[]);
        assert_eq!(
            out.to_vec(),
            hex("7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26")
        );
    }

    #[test]
    fn shake256_empty_input() {
        let mut out = [0u8; 64];
        Shake256::digest(&mut out, &[]);
        assert_eq!(
            out.to_vec(),
            hex(concat!(
                "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f",
                "d75dc4ddd8c0f200cb05019d67b592f6fc821c49479ab48640292eacb3b7c4be"
            ))
        );
    }

    #[test]
    fn shake128_multi_block_input_and_output() {
        let mut out = vec![0u8; 400];
        Shake128::digest(&mut out, &[&message()]);
        assert_eq!(out, hex(SHAKE128_300_400));
    }

    #[test]
    fn shake256_multi_block_input_and_output() {
        let mut out = vec![0u8; 400];
        Shake256::digest(&mut out, &[&message()]);
        assert_eq!(out, hex(SHAKE256_300_400));
    }

    #[test]
    fn sha3_256_empty_input() {
        let mut out = [0u8; 32];
        Sha3_256::digest(&mut out, &[]);
        assert_eq!(
            out.to_vec(),
            hex("a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a")
        );
    }

    #[test]
    fn shake128_x4_matches_four_single_runs() {
        for len in [1, 168, 1280, 1952, 2688] {
            let inputs: [Vec<u8>; 4] =
                core::array::from_fn(|w| (0..18).map(|i| (i * 7 + w) as u8).collect());
            let mut outputs: [Vec<u8>; 4] = core::array::from_fn(|_| vec![0u8; len]);
            let [o0, o1, o2, o3] = &mut outputs;
            shake128_x4(
                [&inputs[0], &inputs[1], &inputs[2], &inputs[3]],
                [o0, o1, o2, o3],
            );
            for (input, output) in inputs.iter().zip(&outputs) {
                let mut expected = vec![0u8; len];
                Shake128::digest(&mut expected, &[input]);
                assert_eq!(output, &expected, "len {len}");
            }
        }
    }

    #[test]
    fn split_absorb_and_squeeze_match_one_shot() {
        let msg = message();
        let mut expected = vec![0u8; 400];
        Shake256::digest(&mut expected, &[&msg]);
        for split in [0, 1, 7, 135, 136, 137, 299] {
            let mut shake = Shake256::new();
            shake.absorb(&msg[..split]);
            shake.absorb(&msg[split..]);
            let mut reader = shake.finalize();
            let mut out = vec![0u8; 400];
            let (a, b) = out.split_at_mut(split.min(400));
            reader.squeeze(a);
            reader.squeeze(b);
            assert_eq!(out, expected, "split at {split}");
        }
    }

    const SHAKE128_300_400: &str = concat!(
        "b6e6dcfba27c30bd5f2c4ae3d8a3eda4a950f14d9d229fb9641d6d120a17f3170443452d432fee61",
        "ebebeff3944a536034d7a335fc9fe4cd009e24be2e7a496c124b93ad886fa72c06462eecc21e48ab",
        "ba3943d5ee11868e988b1e719b33a94c4b801dfbbe67c4f474522471a26c5cca6532cec6130f7066",
        "0bc378cf752da753835cdec2f86a90b1d6abe042ff1866955c4e2a8473bd03e2691ca4ed20134b55",
        "c53663cba9b414a85c7cfddc22909cebc8b21e85aed510db3d578c7ffd1f6450374e7b78db82a831",
        "6b68ff46a3a061d67a892949a8b802d2d99537d66e10afb711e3da9b56695f56991d8a5697fe5751",
        "c23bd6ff8e34ca3c5f292f88d52267a70c5ab4c6440a68a75da4c581ab8edd21602be6bfe92abebc",
        "e2a62251ce190ed05f9ff3bb4ab62044f7b381195cf365f316f7a558f7f705dc5c57efc4ace5d62e",
        "4823f39252bb85887fa576fb22d6f7ebc321b87b023032cb884e28d714f5e03a2e3124153b9c9be1",
        "63643336d39fdafbce0103b1525bb067891fcbd60a0765a6ebe986457af22a6cfa4666c457b287e1",
    );

    const SHAKE256_300_400: &str = concat!(
        "177c5689012e0ac1f06bea70d7946bf8dfc291cf53ed38086e0b6c81815e3800364a1a05690e3bab",
        "822c4959c3f11f90e6e4d2502487538281d90ed5fe2451f23c771dec6dcafdaccbeeba16ffffc057",
        "bb5a72a12d0cd2d05affdf892a28f22dfed62545a0fbccb7d779d9b0672442f08592da092d2489a5",
        "d5ea6836fd2145de5426343a03bb1cc45c14f03ad0b0136c3bea919d9ad6cc4c7c9c2c5b7f3f11e1",
        "38dda3db9f7feb6c4c08df8a8590dbe1c1256d92134db25fb404467d974e601b20a2c34dca5d3b46",
        "a91f19cc618ef3ae708e8d86b4580633fa1640f944830835a402ce5994fac2d66319ae3728047939",
        "d1d110125f89df20ec4e19d602c38ae257182adec32cfcf5a08ac12ee0af5c3ba03419ca5e4a8bee",
        "b2e2d74a7aa7318b484c36d802e4a590227f7ba58dfd806c0acd18f29a7b43277810a5233f448ed3",
        "77e1cab8eefc17e9256c5de2d3924cbda0b7de9977f105be6bb4b1dbd273749767134c146b558ee2",
        "9fa0f803738b626f6fd84174be0a0ab1101784af8ab19d597fac0cd9e0ffb5f32f3a758e1c4bb03c",
    );
}
