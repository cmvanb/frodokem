pub(crate) fn encode(mu: &[u8], b: usize, d: u32, out: &mut [u16]) {
    let mask = (1u32 << b) - 1;
    for (bytes, entries) in mu.chunks_exact(b).zip(out.chunks_exact_mut(8)) {
        let mut bits = bytes
            .iter()
            .rev()
            .fold(0u32, |acc, &byte| (acc << 8) | byte as u32);
        for entry in entries {
            *entry = ((bits & mask) << (d as usize - b)) as u16;
            bits >>= b;
        }
    }
}

pub(crate) fn decode(m: &[u16], b: usize, d: u32, out: &mut [u8]) {
    let shift = d as usize - b;
    let q_mask = (1u32 << d) - 1;
    let b_mask = (1u32 << b) - 1;
    for (entries, bytes) in m.chunks_exact(8).zip(out.chunks_exact_mut(b)) {
        let mut bits = 0u32;
        for (i, &entry) in entries.iter().enumerate() {
            let rounded = ((entry as u32 & q_mask) + (1 << (shift - 1))) >> shift;
            bits |= (rounded & b_mask) << (b * i);
        }
        bytes.copy_from_slice(&bits.to_le_bytes()[..b]);
    }
}

pub(crate) fn pack(values: &[u16], d: u32, out: &mut [u8]) {
    let mask = (1u128 << d) - 1;
    for (group, bytes) in values.chunks_exact(8).zip(out.chunks_exact_mut(d as usize)) {
        let bits = group
            .iter()
            .fold(0u128, |acc, &value| (acc << d) | (value as u128 & mask));
        bytes.copy_from_slice(&bits.to_be_bytes()[16 - d as usize..]);
    }
}

pub(crate) fn unpack(bytes: &[u8], d: u32, out: &mut [u16]) {
    let mask = (1u128 << d) - 1;
    for (chunk, group) in bytes.chunks_exact(d as usize).zip(out.chunks_exact_mut(8)) {
        let mut wide = [0u8; 16];
        wide[16 - d as usize..].copy_from_slice(chunk);
        let bits = u128::from_be_bytes(wide);
        for (i, value) in group.iter_mut().enumerate() {
            *value = ((bits >> (d as usize * (7 - i))) & mask) as u16;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keccak::{Shake128, Xof};

    fn pseudorandom_bytes(len: usize, label: u8) -> Vec<u8> {
        let mut out = vec![0u8; len];
        Shake128::digest(&mut out, &[&[label]]);
        out
    }

    fn pseudorandom_values(len: usize, label: u8) -> Vec<u16> {
        pseudorandom_bytes(2 * len, label)
            .chunks_exact(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .collect()
    }

    const SETS: [(usize, u32); 3] = [(2, 15), (3, 16), (4, 16)];

    #[test]
    fn encode_places_little_endian_bit_groups_in_the_top_bits() {
        let mut mu = [0u8; 16];
        mu[0] = 0b1110_0100;
        let mut m = [0u16; 64];
        encode(&mu, 2, 15, &mut m);
        assert_eq!(&m[..5], &[0, 1 << 13, 2 << 13, 3 << 13, 0]);
    }

    #[test]
    fn decode_inverts_encode() {
        for (b, d) in SETS {
            let mu = pseudorandom_bytes(8 * b, b as u8);
            let mut m = [0u16; 64];
            encode(&mu, b, d, &mut m);
            let mut decoded = vec![0u8; 8 * b];
            decode(&m, b, d, &mut decoded);
            assert_eq!(decoded, mu, "B = {b}");
        }
    }

    #[test]
    fn decode_tolerates_errors_within_lemma_1_bound() {
        for (b, d) in SETS {
            let bound = 1i32 << (d as usize - b - 1);
            let modulus = 1i32 << d;
            for k in 0..(1u8 << b) {
                let mut mu = vec![0u8; 8 * b];
                mu[0] = k;
                let mut m = [0u16; 64];
                encode(&mu, b, d, &mut m);
                let center = m[0] as i32;
                for (error, expected) in [(-bound, k), (bound - 1, k), (bound, (k + 1) % (1 << b))]
                {
                    m[0] = (center + error).rem_euclid(modulus) as u16;
                    let mut decoded = vec![0u8; 8 * b];
                    decode(&m, b, d, &mut decoded);
                    assert_eq!(
                        decoded[0] & ((1 << b) - 1),
                        expected,
                        "B = {b} k = {k} e = {error}"
                    );
                }
            }
        }
    }

    #[test]
    fn decode_ignores_bits_above_d() {
        let mut m = [0u16; 64];
        m[0] = 0x8000 | (1 << 13);
        let mut decoded = [0u8; 16];
        decode(&m, 2, 15, &mut decoded);
        assert_eq!(decoded[0], 1);
    }

    #[test]
    fn pack_concatenates_values_most_significant_bit_first() {
        let mut values = [0u16; 8];
        values[0] = 1;
        values[1] = 0x2000;
        let mut out = [0u8; 15];
        pack(&values, 15, &mut out);
        assert_eq!(&out[..4], &[0x00, 0x02, 0x80, 0x00]);
        let mut out = [0u8; 16];
        pack(&[0x0102, 0x0304, 0, 0, 0, 0, 0, 0xfffe], 16, &mut out);
        assert_eq!(&out[..4], &[0x01, 0x02, 0x03, 0x04]);
        assert_eq!(&out[14..], &[0xff, 0xfe]);
    }

    #[test]
    fn pack_drops_bits_above_d() {
        let mut out = [0u8; 15];
        pack(&[0xffff, 0, 0, 0, 0, 0, 0, 0], 15, &mut out);
        assert_eq!(&out[..3], &[0xff, 0xfe, 0x00]);
    }

    #[test]
    fn unpack_inverts_pack() {
        for d in [15, 16] {
            let values = pseudorandom_values(640 * 8, d as u8);
            let mut bytes = vec![0u8; values.len() * d as usize / 8];
            pack(&values, d, &mut bytes);
            let mut unpacked = vec![0u16; values.len()];
            unpack(&bytes, d, &mut unpacked);
            let mask = ((1u32 << d) - 1) as u16;
            let expected: Vec<u16> = values.iter().map(|v| v & mask).collect();
            assert_eq!(unpacked, expected, "D = {d}");
        }
    }
}
