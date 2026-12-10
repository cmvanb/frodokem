use crate::aes::{Aes128, Block};
use crate::keccak::shake128_x4;
#[cfg(test)]
use crate::keccak::{Shake128, Xof};

pub(crate) const NBAR: usize = 8;
const ROWS: usize = 8;

pub(crate) trait GenA {
    fn new(seed_a: &[u8; 16]) -> Self;
    fn rows(&mut self, first: usize, n: usize, out: &mut [u16]);
}

pub(crate) struct AesGen {
    aes: Aes128,
    #[cfg_attr(
        all(
            target_arch = "x86_64",
            target_feature = "aes",
            target_feature = "vaes"
        ),
        allow(dead_code)
    )]
    blocks: Vec<Block>,
}

impl GenA for AesGen {
    fn new(seed_a: &[u8; 16]) -> Self {
        Self {
            aes: Aes128::new(seed_a),
            blocks: Vec::new(),
        }
    }

    #[cfg(all(
        target_arch = "x86_64",
        target_feature = "aes",
        target_feature = "vaes"
    ))]
    fn rows(&mut self, first: usize, n: usize, out: &mut [u16]) {
        self.aes.matrix_rows(first, n, out);
    }

    #[cfg(not(all(
        target_arch = "x86_64",
        target_feature = "aes",
        target_feature = "vaes"
    )))]
    fn rows(&mut self, first: usize, n: usize, out: &mut [u16]) {
        self.blocks.clear();
        for i in first..first + out.len() / n {
            for j in (0..n).step_by(8) {
                let mut block = [0u8; 16];
                block[..2].copy_from_slice(&(i as u16).to_le_bytes());
                block[2..4].copy_from_slice(&(j as u16).to_le_bytes());
                self.blocks.push(block);
            }
        }
        self.aes.encrypt_blocks(&mut self.blocks);
        for (block, values) in self.blocks.iter().zip(out.chunks_exact_mut(8)) {
            for (value, pair) in values.iter_mut().zip(block.chunks_exact(2)) {
                *value = u16::from_le_bytes([pair[0], pair[1]]);
            }
        }
    }
}

pub(crate) struct ShakeGen {
    inputs: [[u8; 18]; 4],
    bytes: [Vec<u8>; 4],
}

impl GenA for ShakeGen {
    fn new(seed_a: &[u8; 16]) -> Self {
        let mut input = [0u8; 18];
        input[2..].copy_from_slice(seed_a);
        Self {
            inputs: [input; 4],
            bytes: Default::default(),
        }
    }

    fn rows(&mut self, first: usize, n: usize, out: &mut [u16]) {
        for bytes in &mut self.bytes {
            bytes.resize(2 * n, 0);
        }
        for (group, rows) in out.chunks_mut(4 * n).enumerate() {
            let count = rows.len() / n;
            for (w, input) in self.inputs.iter_mut().enumerate() {
                let i = first + 4 * group + w.min(count - 1);
                input[..2].copy_from_slice(&(i as u16).to_le_bytes());
            }
            let [b0, b1, b2, b3] = &mut self.bytes;
            let [i0, i1, i2, i3] = &self.inputs;
            shake128_x4([i0, i1, i2, i3], [b0, b1, b2, b3]);
            for (row, bytes) in rows.chunks_exact_mut(n).zip(&self.bytes) {
                for (value, pair) in row.iter_mut().zip(bytes.chunks_exact(2)) {
                    *value = u16::from_le_bytes([pair[0], pair[1]]);
                }
            }
        }
    }
}

pub(crate) fn mul_add_as_plus_e<G: GenA>(
    generator: &mut G,
    n: usize,
    s_t: &[u16],
    e: &[u16],
    out: &mut [u16],
) {
    let mut a = vec![0u16; ROWS * n];
    for first in (0..n).step_by(ROWS) {
        generator.rows(first, n, &mut a);
        for (a_row, (out_row, e_row)) in a.chunks_exact(n).zip(
            out[first * NBAR..]
                .chunks_exact_mut(NBAR)
                .zip(e[first * NBAR..].chunks_exact(NBAR)),
        ) {
            for ((o, &e_value), s_row) in out_row.iter_mut().zip(e_row).zip(s_t.chunks_exact(n)) {
                *o = e_value.wrapping_add(dot(a_row, s_row));
            }
        }
    }
}

fn dot(a: &[u16], b: &[u16]) -> u16 {
    a.iter()
        .zip(b)
        .fold(0u16, |acc, (x, y)| acc.wrapping_add(x.wrapping_mul(*y)))
}

pub(crate) fn mul_add_sa_plus_e<G: GenA>(
    generator: &mut G,
    n: usize,
    s: &[u16],
    e: &[u16],
    out: &mut [u16],
) {
    out.copy_from_slice(e);
    let mut a = vec![0u16; ROWS * n];
    for first in (0..n).step_by(ROWS) {
        generator.rows(first, n, &mut a);
        for (out_row, s_row) in out.chunks_exact_mut(n).zip(s.chunks_exact(n)) {
            for (a_row, &coefficient) in a.chunks_exact(n).zip(&s_row[first..first + ROWS]) {
                for (o, &value) in out_row.iter_mut().zip(a_row) {
                    *o = o.wrapping_add(coefficient.wrapping_mul(value));
                }
            }
        }
    }
}

pub(crate) fn mul_add_sb_plus_e(n: usize, s: &[u16], b: &[u16], e: &[u16], out: &mut [u16]) {
    out.copy_from_slice(e);
    for (out_row, s_row) in out.chunks_exact_mut(NBAR).zip(s.chunks_exact(n)) {
        let mut acc = [0u16; NBAR];
        for (&coefficient, b_row) in s_row.iter().zip(b.chunks_exact(NBAR)) {
            for (a, &value) in acc.iter_mut().zip(b_row) {
                *a = a.wrapping_add(coefficient.wrapping_mul(value));
            }
        }
        for (o, a) in out_row.iter_mut().zip(acc) {
            *o = o.wrapping_add(a);
        }
    }
}

pub(crate) fn mul_bs(n: usize, b: &[u16], s_t: &[u16], out: &mut [u16]) {
    for (out_row, b_row) in out.chunks_exact_mut(NBAR).zip(b.chunks_exact(n)) {
        for (o, s_row) in out_row.iter_mut().zip(s_t.chunks_exact(n)) {
            *o = dot(b_row, s_row);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const N: usize = 32;

    fn seed() -> [u8; 16] {
        core::array::from_fn(|i| (i * 17 + 5) as u8)
    }

    fn values(len: usize, label: u8) -> Vec<u16> {
        let mut bytes = vec![0u8; 2 * len];
        Shake128::digest(&mut bytes, &[&[label]]);
        bytes
            .chunks_exact(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .collect()
    }

    fn full_a<G: GenA>() -> Vec<u16> {
        let mut a = vec![0u16; N * N];
        G::new(&seed()).rows(0, N, &mut a);
        a
    }

    fn naive(a: &[u16], b: &[u16], rows: usize, inner: usize, cols: usize) -> Vec<u16> {
        let mut out = vec![0u16; rows * cols];
        for i in 0..rows {
            for j in 0..cols {
                for k in 0..inner {
                    out[i * cols + j] = out[i * cols + j]
                        .wrapping_add(a[i * inner + k].wrapping_mul(b[k * cols + j]));
                }
            }
        }
        out
    }

    fn transpose(m: &[u16], rows: usize, cols: usize) -> Vec<u16> {
        (0..rows * cols)
            .map(|idx| m[(idx % rows) * cols + idx / rows])
            .collect()
    }

    fn add(a: &[u16], b: &[u16]) -> Vec<u16> {
        a.iter().zip(b).map(|(x, y)| x.wrapping_add(*y)).collect()
    }

    #[test]
    fn aes_gen_follows_draft_section_6_7_1() {
        let a = full_a::<AesGen>();
        let aes = Aes128::new(&seed());
        for i in [0, 1, 17, N - 1] {
            for j in (0..N).step_by(8) {
                let mut block = [[0u8; 16]];
                block[0][..2].copy_from_slice(&(i as u16).to_le_bytes());
                block[0][2..4].copy_from_slice(&(j as u16).to_le_bytes());
                aes.encrypt_blocks(&mut block);
                for k in 0..8 {
                    let expected = u16::from_le_bytes([block[0][2 * k], block[0][2 * k + 1]]);
                    assert_eq!(a[i * N + j + k], expected, "A[{i}, {}]", j + k);
                }
            }
        }
    }

    #[test]
    fn shake_gen_follows_draft_section_6_7_2() {
        let a = full_a::<ShakeGen>();
        for i in [0, 1, 17, N - 1] {
            let mut bytes = vec![0u8; 2 * N];
            Shake128::digest(&mut bytes, &[&(i as u16).to_le_bytes(), &seed()]);
            for j in 0..N {
                assert_eq!(
                    a[i * N + j],
                    u16::from_le_bytes([bytes[2 * j], bytes[2 * j + 1]])
                );
            }
        }
    }

    #[test]
    fn gen_rows_start_at_the_requested_row() {
        let a = full_a::<AesGen>();
        let mut block = vec![0u16; ROWS * N];
        AesGen::new(&seed()).rows(ROWS, N, &mut block);
        assert_eq!(block, a[ROWS * N..2 * ROWS * N]);
    }

    #[test]
    fn as_plus_e_matches_naive_product() {
        let a = full_a::<ShakeGen>();
        let s_t = values(NBAR * N, 1);
        let e = values(N * NBAR, 2);
        let mut out = vec![0u16; N * NBAR];
        mul_add_as_plus_e(&mut ShakeGen::new(&seed()), N, &s_t, &e, &mut out);
        let s = transpose(&s_t, NBAR, N);
        assert_eq!(out, add(&naive(&a, &s, N, N, NBAR), &e));
    }

    #[test]
    fn sa_plus_e_matches_naive_product() {
        let a = full_a::<AesGen>();
        let s = values(NBAR * N, 3);
        let e = values(NBAR * N, 4);
        let mut out = vec![0u16; NBAR * N];
        mul_add_sa_plus_e(&mut AesGen::new(&seed()), N, &s, &e, &mut out);
        assert_eq!(out, add(&naive(&s, &a, NBAR, N, N), &e));
    }

    #[test]
    fn sb_plus_e_matches_naive_product() {
        let s = values(NBAR * N, 5);
        let b = values(N * NBAR, 6);
        let e = values(NBAR * NBAR, 7);
        let mut out = vec![0u16; NBAR * NBAR];
        mul_add_sb_plus_e(N, &s, &b, &e, &mut out);
        assert_eq!(out, add(&naive(&s, &b, NBAR, N, NBAR), &e));
    }

    #[test]
    fn bs_matches_naive_product() {
        let b = values(NBAR * N, 8);
        let s_t = values(NBAR * N, 9);
        let mut out = vec![0u16; NBAR * NBAR];
        mul_bs(N, &b, &s_t, &mut out);
        let s = transpose(&s_t, NBAR, N);
        assert_eq!(out, naive(&b, &s, NBAR, N, NBAR));
    }
}
