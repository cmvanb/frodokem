use crate::keccak::{Shake256, Xof};
use std::io::Write;
use std::process::{Command, Stdio};

const CASES: u32 = 64;

fn digest(bytes: &[u8]) -> String {
    let mut out = [0u8; 32];
    Shake256::digest(&mut out, &[bytes]);
    to_hex(&out)
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn case_bytes(module: &str, case: u32, len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    Shake256::digest(&mut out, &[module.as_bytes(), &case.to_le_bytes()]);
    out
}

fn run_oracle(module: &str, input: &str) -> Vec<String> {
    let dir =
        std::env::var("FRODOKEM_ORACLE").expect("set FRODOKEM_ORACLE to the driver directory");
    let mut child = Command::new(format!("{dir}/{module}"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("start oracle");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success(), "oracle {module} failed");
    String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect()
}

macro_rules! oracle {
    ($($module:ident: $encaps_bytes:expr, $encapsulate:expr;)*) => {
        $(
            #[test]
            #[ignore]
            fn $module() {
                use crate::$module::*;
                let name = stringify!($module);
                let keygen_bytes = SEED_S_BYTES + SEED_SE_BYTES + SEED_Z_BYTES;
                let mut input = String::new();
                let mut expected = Vec::new();
                for case in 0..CASES {
                    let randomness = case_bytes(name, case, keygen_bytes + $encaps_bytes + 8);
                    let (seeds, rest) = randomness.split_at(keygen_bytes);
                    let (encaps, tamper) = rest.split_at($encaps_bytes);
                    let position = u32::from_le_bytes(tamper[..4].try_into().unwrap()) as usize % CIPHERTEXT_BYTES;
                    let flip = tamper[4] | 1;

                    let (s, rest) = seeds.split_first_chunk().unwrap();
                    let (seed_se, z) = rest.split_first_chunk().unwrap();
                    let (pk, sk) = keypair_from_seeds(s, seed_se, z.try_into().unwrap());
                    let (ct, ss) = $encapsulate(&pk, encaps);
                    let ss_valid = decapsulate(&sk, &ct);
                    let mut tampered = ct.as_bytes().to_vec();
                    tampered[position] ^= flip;
                    let ss_tampered = decapsulate(&sk, &Ciphertext::from_bytes(&tampered).unwrap());

                    input.push_str(&format!("{}{} {position} {flip}\n", to_hex(seeds), to_hex(encaps)));
                    expected.push(format!(
                        "{} {} {} {} {} {}",
                        digest(pk.as_bytes()),
                        digest(sk.as_bytes()),
                        digest(ct.as_bytes()),
                        to_hex(ss.as_bytes()),
                        to_hex(ss_valid.as_bytes()),
                        to_hex(ss_tampered.as_bytes()),
                    ));
                }
                let actual = run_oracle(name, &input);
                assert_eq!(actual.len(), expected.len());
                for (case, (a, e)) in actual.iter().zip(&expected).enumerate() {
                    assert_eq!(a.trim_end(), e, "{name} case {case}");
                }
            }
        )*
    };
}

oracle! {
    frodo640_aes: MU_BYTES + SALT_BYTES, |pk, r: &[u8]| { let (mu, salt) = r.split_first_chunk().unwrap(); encapsulate_with(pk, mu, salt.try_into().unwrap()) };
    frodo640_shake: MU_BYTES + SALT_BYTES, |pk, r: &[u8]| { let (mu, salt) = r.split_first_chunk().unwrap(); encapsulate_with(pk, mu, salt.try_into().unwrap()) };
    frodo976_aes: MU_BYTES + SALT_BYTES, |pk, r: &[u8]| { let (mu, salt) = r.split_first_chunk().unwrap(); encapsulate_with(pk, mu, salt.try_into().unwrap()) };
    frodo976_shake: MU_BYTES + SALT_BYTES, |pk, r: &[u8]| { let (mu, salt) = r.split_first_chunk().unwrap(); encapsulate_with(pk, mu, salt.try_into().unwrap()) };
    frodo1344_aes: MU_BYTES + SALT_BYTES, |pk, r: &[u8]| { let (mu, salt) = r.split_first_chunk().unwrap(); encapsulate_with(pk, mu, salt.try_into().unwrap()) };
    frodo1344_shake: MU_BYTES + SALT_BYTES, |pk, r: &[u8]| { let (mu, salt) = r.split_first_chunk().unwrap(); encapsulate_with(pk, mu, salt.try_into().unwrap()) };
    efrodo640_aes: MU_BYTES, |pk, r: &[u8]| encapsulate_with(pk, r.try_into().unwrap());
    efrodo640_shake: MU_BYTES, |pk, r: &[u8]| encapsulate_with(pk, r.try_into().unwrap());
    efrodo976_aes: MU_BYTES, |pk, r: &[u8]| encapsulate_with(pk, r.try_into().unwrap());
    efrodo976_shake: MU_BYTES, |pk, r: &[u8]| encapsulate_with(pk, r.try_into().unwrap());
    efrodo1344_aes: MU_BYTES, |pk, r: &[u8]| encapsulate_with(pk, r.try_into().unwrap());
    efrodo1344_shake: MU_BYTES, |pk, r: &[u8]| encapsulate_with(pk, r.try_into().unwrap());
}
