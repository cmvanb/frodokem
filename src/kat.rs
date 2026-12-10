use crate::aes::{Aes256, Block};
use crate::testutil::hex;

pub(crate) struct Drbg {
    key: [u8; 32],
    v: Block,
}

impl Drbg {
    pub(crate) fn new(entropy: &[u8; 48]) -> Self {
        let mut drbg = Self {
            key: [0; 32],
            v: [0; 16],
        };
        drbg.update(Some(entropy));
        drbg
    }

    fn next_block(&mut self, aes: &Aes256) -> Block {
        for byte in self.v.iter_mut().rev() {
            *byte = byte.wrapping_add(1);
            if *byte != 0 {
                break;
            }
        }
        let mut block = self.v;
        aes.encrypt(&mut block);
        block
    }

    fn update(&mut self, provided: Option<&[u8; 48]>) {
        let aes = Aes256::new(&self.key);
        let mut temp = [0u8; 48];
        for chunk in temp.chunks_exact_mut(16) {
            chunk.copy_from_slice(&self.next_block(&aes));
        }
        if let Some(provided) = provided {
            for (t, p) in temp.iter_mut().zip(provided) {
                *t ^= p;
            }
        }
        self.key.copy_from_slice(&temp[..32]);
        self.v.copy_from_slice(&temp[32..]);
    }

    pub(crate) fn fill(&mut self, out: &mut [u8]) {
        let aes = Aes256::new(&self.key);
        for chunk in out.chunks_mut(16) {
            let block = self.next_block(&aes);
            chunk.copy_from_slice(&block[..chunk.len()]);
        }
        self.update(None);
    }
}

pub(crate) struct Vector {
    pub(crate) count: usize,
    pub(crate) seed: [u8; 48],
    pub(crate) pk: [u8; 32],
    pub(crate) sk: [u8; 32],
    pub(crate) ct: [u8; 32],
    pub(crate) ss: Vec<u8>,
}

pub(crate) fn vectors(fixture: &str) -> Vec<Vector> {
    fixture
        .lines()
        .map(|line| {
            let fields: Vec<&str> = line.split(' ').collect();
            Vector {
                count: fields[0].parse().unwrap(),
                seed: hex(fields[1]).try_into().unwrap(),
                pk: hex(fields[2]).try_into().unwrap(),
                sk: hex(fields[3]).try_into().unwrap(),
                ct: hex(fields[4]).try_into().unwrap(),
                ss: hex(fields[5]),
            }
        })
        .collect()
}

pub(crate) const FIXTURES: [(&str, &str); 12] = [
    (
        "frodo640_aes",
        include_str!("../testdata/kat/frodo640_aes.txt"),
    ),
    (
        "frodo640_shake",
        include_str!("../testdata/kat/frodo640_shake.txt"),
    ),
    (
        "frodo976_aes",
        include_str!("../testdata/kat/frodo976_aes.txt"),
    ),
    (
        "frodo976_shake",
        include_str!("../testdata/kat/frodo976_shake.txt"),
    ),
    (
        "frodo1344_aes",
        include_str!("../testdata/kat/frodo1344_aes.txt"),
    ),
    (
        "frodo1344_shake",
        include_str!("../testdata/kat/frodo1344_shake.txt"),
    ),
    (
        "efrodo640_aes",
        include_str!("../testdata/kat/efrodo640_aes.txt"),
    ),
    (
        "efrodo640_shake",
        include_str!("../testdata/kat/efrodo640_shake.txt"),
    ),
    (
        "efrodo976_aes",
        include_str!("../testdata/kat/efrodo976_aes.txt"),
    ),
    (
        "efrodo976_shake",
        include_str!("../testdata/kat/efrodo976_shake.txt"),
    ),
    (
        "efrodo1344_aes",
        include_str!("../testdata/kat/efrodo1344_aes.txt"),
    ),
    (
        "efrodo1344_shake",
        include_str!("../testdata/kat/efrodo1344_shake.txt"),
    ),
];

#[test]
fn drbg_regenerates_every_kat_seed() {
    for (name, fixture) in FIXTURES {
        let mut drbg = Drbg::new(&core::array::from_fn(|i| i as u8));
        let vectors = vectors(fixture);
        assert_eq!(vectors.len(), 100, "{name}");
        for vector in vectors {
            let mut seed = [0u8; 48];
            drbg.fill(&mut seed);
            assert_eq!(seed, vector.seed, "{name} count {}", vector.count);
        }
    }
}
