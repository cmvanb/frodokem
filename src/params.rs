use crate::keccak::{Shake128, Shake256, Xof};
use crate::matrix::{AesGen, GenA, NBAR, ShakeGen};

pub(crate) const LEN_A: usize = 16;

pub(crate) const CDF_640: [u16; 13] = [
    4643, 13363, 20579, 25843, 29227, 31145, 32103, 32525, 32689, 32745, 32762, 32766, 32767,
];
pub(crate) const CDF_976: [u16; 11] = [
    5638, 15915, 23689, 28571, 31116, 32217, 32613, 32731, 32760, 32766, 32767,
];
pub(crate) const CDF_1344: [u16; 7] = [9142, 23462, 30338, 32361, 32725, 32765, 32767];

pub(crate) trait Params {
    const N: usize;
    const D: u32;
    const B: usize;
    const LEN_SEC: usize;
    const LEN_SE: usize;
    const LEN_SALT: usize;
    const CDF: &'static [u16];
    type Xof: Xof;
    type Gen: GenA;

    const C1_BYTES: usize = Self::D as usize * Self::N * NBAR / 8;
    const C2_BYTES: usize = Self::D as usize * NBAR * NBAR / 8;
    const PK_BYTES: usize = LEN_A + Self::C1_BYTES;
    const SK_BYTES: usize = Self::LEN_SEC + Self::PK_BYTES + 2 * Self::N * NBAR + Self::LEN_SEC;
    const CT_BYTES: usize = Self::C1_BYTES + Self::C2_BYTES + Self::LEN_SALT;
}

macro_rules! parameter_sets {
    ($($name:ident: $n:literal, $d:literal, $b:literal, $sec:literal, $se:literal, $salt:literal,
       $cdf:ident, $xof:ty, $generator:ty;)*) => {
        $(
            pub(crate) struct $name;

            impl Params for $name {
                const N: usize = $n;
                const D: u32 = $d;
                const B: usize = $b;
                const LEN_SEC: usize = $sec;
                const LEN_SE: usize = $se;
                const LEN_SALT: usize = $salt;
                const CDF: &'static [u16] = &$cdf;
                type Xof = $xof;
                type Gen = $generator;
            }
        )*
    };
}

parameter_sets! {
    Frodo640Aes: 640, 15, 2, 16, 32, 32, CDF_640, Shake128, AesGen;
    Frodo640Shake: 640, 15, 2, 16, 32, 32, CDF_640, Shake128, ShakeGen;
    Frodo976Aes: 976, 16, 3, 24, 48, 48, CDF_976, Shake256, AesGen;
    Frodo976Shake: 976, 16, 3, 24, 48, 48, CDF_976, Shake256, ShakeGen;
    Frodo1344Aes: 1344, 16, 4, 32, 64, 64, CDF_1344, Shake256, AesGen;
    Frodo1344Shake: 1344, 16, 4, 32, 64, 64, CDF_1344, Shake256, ShakeGen;
    EFrodo640Aes: 640, 15, 2, 16, 16, 0, CDF_640, Shake128, AesGen;
    EFrodo640Shake: 640, 15, 2, 16, 16, 0, CDF_640, Shake128, ShakeGen;
    EFrodo976Aes: 976, 16, 3, 24, 24, 0, CDF_976, Shake256, AesGen;
    EFrodo976Shake: 976, 16, 3, 24, 24, 0, CDF_976, Shake256, ShakeGen;
    EFrodo1344Aes: 1344, 16, 4, 32, 32, 0, CDF_1344, Shake256, AesGen;
    EFrodo1344Shake: 1344, 16, 4, 32, 32, 0, CDF_1344, Shake256, ShakeGen;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sizes<P: Params>() -> [usize; 4] {
        [P::SK_BYTES, P::PK_BYTES, P::CT_BYTES, P::LEN_SEC]
    }

    #[test]
    fn sizes_match_draft_table_6() {
        assert_eq!(sizes::<Frodo640Aes>(), [19888, 9616, 9752, 16]);
        assert_eq!(sizes::<Frodo640Shake>(), [19888, 9616, 9752, 16]);
        assert_eq!(sizes::<EFrodo640Aes>(), [19888, 9616, 9720, 16]);
        assert_eq!(sizes::<EFrodo640Shake>(), [19888, 9616, 9720, 16]);
        assert_eq!(sizes::<Frodo976Aes>(), [31296, 15632, 15792, 24]);
        assert_eq!(sizes::<Frodo976Shake>(), [31296, 15632, 15792, 24]);
        assert_eq!(sizes::<EFrodo976Aes>(), [31296, 15632, 15744, 24]);
        assert_eq!(sizes::<EFrodo976Shake>(), [31296, 15632, 15744, 24]);
        assert_eq!(sizes::<Frodo1344Aes>(), [43088, 21520, 21696, 32]);
        assert_eq!(sizes::<Frodo1344Shake>(), [43088, 21520, 21696, 32]);
        assert_eq!(sizes::<EFrodo1344Aes>(), [43088, 21520, 21632, 32]);
        assert_eq!(sizes::<EFrodo1344Shake>(), [43088, 21520, 21632, 32]);
    }
}
