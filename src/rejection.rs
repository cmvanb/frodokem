use crate::keccak::{Shake128, Shake256, Xof};

fn implicit_rejection<X: Xof>(ct: &[u8], s: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; s.len()];
    X::digest(&mut out, &[ct, s]);
    out
}

macro_rules! rejection {
    ($($module:ident: $xof:ty, $salt_bytes:expr, $encapsulate:expr;)*) => {
        $(
            #[test]
            fn $module() {
                use crate::$module::*;
                let (pk, sk) = keypair_from_seeds(&[1; SEED_S_BYTES], &[2; SEED_SE_BYTES], &[3; SEED_Z_BYTES]);
                let (ct, ss) = $encapsulate(&pk);
                let s = &sk.as_bytes()[..SEED_S_BYTES];
                assert_eq!(decapsulate(&sk, &ct).as_bytes(), ss.as_bytes());

                let c1_bytes = PUBLIC_KEY_BYTES - SEED_Z_BYTES;
                let salt_bytes = $salt_bytes;
                let c2_end = CIPHERTEXT_BYTES - salt_bytes;
                let mut positions = vec![0, c1_bytes - 1, c1_bytes, c2_end - 1, CIPHERTEXT_BYTES - 1];
                if salt_bytes > 0 {
                    positions.push(c2_end);
                }
                for position in positions {
                    for flip in [0x01u8, 0x80] {
                        let mut bytes = ct.as_bytes().to_vec();
                        bytes[position] ^= flip;
                        let tampered = Ciphertext::from_bytes(&bytes).unwrap();
                        let got = decapsulate(&sk, &tampered);
                        assert_eq!(
                            got.as_bytes(),
                            &implicit_rejection::<$xof>(&bytes, s)[..],
                            "byte {position} flip {flip:#x}"
                        );
                        assert_ne!(got.as_bytes(), ss.as_bytes());
                    }
                }

                for fill in [0x00u8, 0xff] {
                    let bytes = vec![fill; CIPHERTEXT_BYTES];
                    let got = decapsulate(&sk, &Ciphertext::from_bytes(&bytes).unwrap());
                    assert_eq!(got.as_bytes(), &implicit_rejection::<$xof>(&bytes, s)[..], "fill {fill:#x}");
                }
            }
        )*
    };
}

rejection! {
    frodo640_aes: Shake128, SALT_BYTES, |pk| encapsulate_with(pk, &[4; MU_BYTES], &[5; SALT_BYTES]);
    frodo640_shake: Shake128, SALT_BYTES, |pk| encapsulate_with(pk, &[4; MU_BYTES], &[5; SALT_BYTES]);
    frodo976_aes: Shake256, SALT_BYTES, |pk| encapsulate_with(pk, &[4; MU_BYTES], &[5; SALT_BYTES]);
    frodo976_shake: Shake256, SALT_BYTES, |pk| encapsulate_with(pk, &[4; MU_BYTES], &[5; SALT_BYTES]);
    frodo1344_aes: Shake256, SALT_BYTES, |pk| encapsulate_with(pk, &[4; MU_BYTES], &[5; SALT_BYTES]);
    frodo1344_shake: Shake256, SALT_BYTES, |pk| encapsulate_with(pk, &[4; MU_BYTES], &[5; SALT_BYTES]);
    efrodo640_aes: Shake128, 0, |pk| encapsulate_with(pk, &[4; MU_BYTES]);
    efrodo640_shake: Shake128, 0, |pk| encapsulate_with(pk, &[4; MU_BYTES]);
    efrodo976_aes: Shake256, 0, |pk| encapsulate_with(pk, &[4; MU_BYTES]);
    efrodo976_shake: Shake256, 0, |pk| encapsulate_with(pk, &[4; MU_BYTES]);
    efrodo1344_aes: Shake256, 0, |pk| encapsulate_with(pk, &[4; MU_BYTES]);
    efrodo1344_shake: Shake256, 0, |pk| encapsulate_with(pk, &[4; MU_BYTES]);
}
