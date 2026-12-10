macro_rules! parameter_set {
    (@common $module:ident, $params:ident) => {
        use crate::ct::wipe;
        use crate::params::{$params as P, LEN_A, Params};
        use crate::{LengthError, RandomError, RandomSource, kem};

        pub const PUBLIC_KEY_BYTES: usize = <P as Params>::PK_BYTES;
        pub const SECRET_KEY_BYTES: usize = <P as Params>::SK_BYTES;
        pub const CIPHERTEXT_BYTES: usize = <P as Params>::CT_BYTES;
        pub const SHARED_SECRET_BYTES: usize = <P as Params>::LEN_SEC;
        pub const SEED_S_BYTES: usize = <P as Params>::LEN_SEC;
        pub const SEED_SE_BYTES: usize = <P as Params>::LEN_SE;
        pub const SEED_Z_BYTES: usize = LEN_A;
        pub const MU_BYTES: usize = <P as Params>::LEN_SEC;

        #[derive(Clone, PartialEq, Eq)]
        pub struct PublicKey(Box<[u8; PUBLIC_KEY_BYTES]>);

        pub struct SecretKey(Box<[u8; SECRET_KEY_BYTES]>);

        #[derive(Clone, PartialEq, Eq)]
        pub struct Ciphertext(Box<[u8; CIPHERTEXT_BYTES]>);

        pub struct SharedSecret([u8; SHARED_SECRET_BYTES]);

        impl PublicKey {
            pub fn from_bytes(bytes: &[u8]) -> Result<Self, LengthError> {
                crate::boxed(bytes).map(Self)
            }

            pub fn as_bytes(&self) -> &[u8] {
                &self.0[..]
            }
        }

        impl SecretKey {
            pub fn from_bytes(bytes: &[u8]) -> Result<Self, LengthError> {
                crate::boxed(bytes).map(Self)
            }

            pub fn as_bytes(&self) -> &[u8] {
                &self.0[..]
            }
        }

        impl Drop for SecretKey {
            fn drop(&mut self) {
                wipe(&mut self.0[..]);
            }
        }

        impl Ciphertext {
            pub fn from_bytes(bytes: &[u8]) -> Result<Self, LengthError> {
                crate::boxed(bytes).map(Self)
            }

            pub fn as_bytes(&self) -> &[u8] {
                &self.0[..]
            }
        }

        impl SharedSecret {
            pub fn as_bytes(&self) -> &[u8] {
                &self.0
            }
        }

        impl Drop for SharedSecret {
            fn drop(&mut self) {
                wipe(&mut self.0);
            }
        }

        pub fn keypair_from_seeds(
            s: &[u8; SEED_S_BYTES],
            seed_se: &[u8; SEED_SE_BYTES],
            z: &[u8; SEED_Z_BYTES],
        ) -> (PublicKey, SecretKey) {
            let mut pk = PublicKey(crate::zeroed());
            let mut sk = SecretKey(crate::zeroed());
            kem::keypair::<P>(s, seed_se, z, &mut pk.0[..], &mut sk.0[..]);
            (pk, sk)
        }

        pub fn keypair(rng: &mut impl RandomSource) -> Result<(PublicKey, SecretKey), RandomError> {
            let mut seeds = [0u8; SEED_S_BYTES + SEED_SE_BYTES + SEED_Z_BYTES];
            let result = rng.fill(&mut seeds).map(|()| {
                let (s, rest) = seeds.split_first_chunk().unwrap();
                let (seed_se, z) = rest.split_first_chunk().unwrap();
                keypair_from_seeds(s, seed_se, z.try_into().unwrap())
            });
            wipe(&mut seeds);
            result
        }

        pub fn decapsulate(sk: &SecretKey, ct: &Ciphertext) -> SharedSecret {
            let mut ss = SharedSecret([0; SHARED_SECRET_BYTES]);
            kem::decapsulate::<P>(&sk.0[..], &ct.0[..], &mut ss.0);
            ss
        }

        fn encapsulate_bytes(pk: &PublicKey, mu: &[u8], salt: &[u8]) -> (Ciphertext, SharedSecret) {
            let mut ct = Ciphertext(crate::zeroed());
            let mut ss = SharedSecret([0; SHARED_SECRET_BYTES]);
            kem::encapsulate::<P>(&pk.0[..], mu, salt, &mut ct.0[..], &mut ss.0);
            (ct, ss)
        }
    };
    (salted $module:ident, $params:ident) => {
        pub mod $module {
            parameter_set!(@common $module, $params);

            pub const SALT_BYTES: usize = <P as Params>::LEN_SALT;

            pub fn encapsulate_with(
                pk: &PublicKey,
                mu: &[u8; MU_BYTES],
                salt: &[u8; SALT_BYTES],
            ) -> (Ciphertext, SharedSecret) {
                encapsulate_bytes(pk, mu, salt)
            }

            pub fn encapsulate(
                pk: &PublicKey,
                rng: &mut impl RandomSource,
            ) -> Result<(Ciphertext, SharedSecret), RandomError> {
                let mut randomness = [0u8; MU_BYTES + SALT_BYTES];
                let result = rng.fill(&mut randomness).map(|()| {
                    let (mu, salt) = randomness.split_first_chunk().unwrap();
                    encapsulate_with(pk, mu, salt.try_into().unwrap())
                });
                wipe(&mut randomness);
                result
            }
        }
    };
    (ephemeral $module:ident, $params:ident) => {
        pub mod $module {
            parameter_set!(@common $module, $params);

            pub fn encapsulate_with(pk: &PublicKey, mu: &[u8; MU_BYTES]) -> (Ciphertext, SharedSecret) {
                encapsulate_bytes(pk, mu, &[])
            }

            pub fn encapsulate(
                pk: &PublicKey,
                rng: &mut impl RandomSource,
            ) -> Result<(Ciphertext, SharedSecret), RandomError> {
                let mut mu = [0u8; MU_BYTES];
                let result = rng.fill(&mut mu).map(|()| encapsulate_with(pk, &mu));
                wipe(&mut mu);
                result
            }
        }
    };
}
