use frodokem::{RandomError, RandomSource};
use std::hint::black_box;
use std::time::{Duration, Instant};

struct XorShift(u64);

impl RandomSource for XorShift {
    fn fill(&mut self, dest: &mut [u8]) -> Result<(), RandomError> {
        for byte in dest {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            *byte = self.0 as u8;
        }
        Ok(())
    }
}

fn time_per_op(mut op: impl FnMut()) -> f64 {
    let budget = Duration::from_millis(300);
    let start = Instant::now();
    let mut iterations = 0u32;
    while start.elapsed() < budget {
        op();
        iterations += 1;
    }
    start.elapsed().as_secs_f64() * 1e6 / iterations as f64
}

macro_rules! bench {
    ($filter:expr, $($module:ident),*) => {
        $(
            if stringify!($module).contains($filter) {
                use frodokem::$module::{decapsulate, encapsulate, keypair};
                let mut rng = XorShift(0x9e3779b97f4a7c15);
                let (pk, sk) = keypair(&mut rng).unwrap();
                let (ct, ss) = encapsulate(&pk, &mut rng).unwrap();
                assert_eq!(decapsulate(&sk, &ct).as_bytes(), ss.as_bytes(), "round trip");
                let keygen = time_per_op(|| { black_box(keypair(&mut rng).unwrap()); });
                let encaps = time_per_op(|| { black_box(encapsulate(black_box(&pk), &mut rng).unwrap()); });
                let decaps = time_per_op(|| { black_box(decapsulate(black_box(&sk), black_box(&ct))); });
                println!("{:<18} keygen {keygen:>9.1} us  encaps {encaps:>9.1} us  decaps {decaps:>9.1} us", stringify!($module));
            }
        )*
    };
}

fn main() {
    let filter = std::env::args()
        .skip(1)
        .find(|a| !a.starts_with('-'))
        .unwrap_or_default();
    bench!(
        filter.as_str(),
        frodo640_aes,
        frodo640_shake,
        frodo976_aes,
        frodo976_shake,
        frodo1344_aes,
        frodo1344_shake,
        efrodo640_aes,
        efrodo640_shake,
        efrodo976_aes,
        efrodo976_shake,
        efrodo1344_aes,
        efrodo1344_shake
    );
}
