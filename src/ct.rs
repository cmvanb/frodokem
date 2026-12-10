use core::hint::black_box;

pub(crate) fn equal_mask(a: &[u8], b: &[u8]) -> u8 {
    assert_eq!(a.len(), b.len());
    let diff = a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y));
    ((black_box(diff) as u16).wrapping_sub(1) >> 8) as u8
}

pub(crate) fn select(mask: u8, if_set: &[u8], if_clear: &[u8], out: &mut [u8]) {
    let mask = black_box(mask);
    for ((o, a), b) in out.iter_mut().zip(if_set).zip(if_clear) {
        *o = (a & mask) | (b & !mask);
    }
}

pub(crate) fn wipe<T: Copy + Default>(buf: &mut [T]) {
    buf.fill(T::default());
    black_box(&buf);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn equal_mask_is_all_ones_only_for_equal_slices() {
        let a: Vec<u8> = (0..=255).collect();
        assert_eq!(equal_mask(&a, &a), 0xff);
        for i in 0..a.len() {
            for flip in [1u8, 0x80] {
                let mut b = a.clone();
                b[i] ^= flip;
                assert_eq!(equal_mask(&a, &b), 0, "byte {i} flip {flip}");
            }
        }
    }

    #[test]
    fn select_follows_the_mask() {
        let mut out = [0u8; 4];
        select(0xff, &[1, 2, 3, 4], &[5, 6, 7, 8], &mut out);
        assert_eq!(out, [1, 2, 3, 4]);
        select(0x00, &[1, 2, 3, 4], &[5, 6, 7, 8], &mut out);
        assert_eq!(out, [5, 6, 7, 8]);
    }

    #[test]
    fn wipe_zeroes_the_buffer() {
        let mut buf = [0xabu16; 9];
        wipe(&mut buf);
        assert_eq!(buf, [0; 9]);
    }
}
