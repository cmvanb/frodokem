use std::hint::black_box;
use std::time::Instant;

const SAMPLES: usize = 4000;
const THRESHOLD: f64 = 4.5;

fn welch_t(a: &[f64], b: &[f64]) -> f64 {
    let mean = |x: &[f64]| x.iter().sum::<f64>() / x.len() as f64;
    let variance =
        |x: &[f64], m: f64| x.iter().map(|v| (v - m).powi(2)).sum::<f64>() / (x.len() - 1) as f64;
    let (ma, mb) = (mean(a), mean(b));
    (ma - mb) / (variance(a, ma) / a.len() as f64 + variance(b, mb) / b.len() as f64).sqrt()
}

fn trimmed(mut samples: Vec<f64>) -> Vec<f64> {
    samples.sort_by(f64::total_cmp);
    samples.truncate(samples.len() * 9 / 10);
    samples
}

macro_rules! timing {
    ($($module:ident: $encapsulate:expr;)*) => {
        $(
            #[test]
            #[ignore]
            fn $module() {
                use crate::$module::*;
                let (pk, sk) = keypair_from_seeds(&[1; SEED_S_BYTES], &[2; SEED_SE_BYTES], &[3; SEED_Z_BYTES]);
                let (valid, _) = $encapsulate(&pk);
                let mut bytes = valid.as_bytes().to_vec();
                bytes[CIPHERTEXT_BYTES / 2] ^= 1;
                let invalid = Ciphertext::from_bytes(&bytes).unwrap();
                let mut classes = [Vec::new(), Vec::new()];
                let mut state = 0x2545f4914f6cdd1du64;
                for _ in 0..2 * SAMPLES {
                    state ^= state << 13;
                    state ^= state >> 7;
                    state ^= state << 17;
                    let class = (state & 1) as usize;
                    let ct = if class == 0 { &valid } else { &invalid };
                    let start = Instant::now();
                    black_box(decapsulate(black_box(&sk), black_box(ct)));
                    classes[class].push(start.elapsed().as_nanos() as f64);
                }
                let [valid_times, invalid_times] = classes;
                let t = welch_t(&trimmed(valid_times), &trimmed(invalid_times));
                assert!(t.abs() < THRESHOLD, "{} t = {t:.2}", stringify!($module));
                println!("{} t = {t:.2}", stringify!($module));
            }
        )*
    };
}

timing! {
    frodo640_aes: |pk| encapsulate_with(pk, &[4; MU_BYTES], &[5; SALT_BYTES]);
    frodo640_shake: |pk| encapsulate_with(pk, &[4; MU_BYTES], &[5; SALT_BYTES]);
    efrodo640_shake: |pk| encapsulate_with(pk, &[4; MU_BYTES]);
}
