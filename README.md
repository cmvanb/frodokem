# frodokem

This Rust crate implements FrodoKEM, an IND-CCA secure key encapsulation
mechanism based on the Learning with Errors problem, as specified in [1, 2].
It depends only on `std`.
Its outputs match the reference implementation [3].

FrodoKEM has two variants:

* The standard variant, FrodoKEM, which allows key reuse.
* The ephemeral variant, eFrodoKEM, for applications that encrypt fewer
  than 2⁸ ciphertexts to one public key.

The crate includes the following schemes, each as a module:

* `frodo640_aes`, `frodo976_aes`, `frodo1344_aes`
* `frodo640_shake`, `frodo976_shake`, `frodo1344_shake`
* `efrodo640_aes`, `efrodo976_aes`, `efrodo1344_aes`
* `efrodo640_shake`, `efrodo976_shake`, `efrodo1344_shake`

The `aes` and `shake` suffixes name the function that generates the
public matrix "A": AES128 or SHAKE128.
The levels 640, 976, and 1344 match the post-quantum security of AES128,
AES192, and AES256.

## Contents

* [`src`](src/): the library.
* [`benches`](benches/): the benchmark.
* [`testdata/kat`](testdata/kat/): SHA3-256 digests of the reference
  Known Answer Test (KAT) files, and the script that generates them.
* [`tools/oracle`](tools/oracle/): a driver and build script for the
  reference implementation, used by the oracle tests.
* [`tools/bench`](tools/bench/): a script that runs the reference
  benchmarks.

## Usage

The caller supplies randomness through the `RandomSource` trait:

```rust
use frodokem::frodo976_aes::{decapsulate, encapsulate, keypair};
use frodokem::{RandomError, RandomSource};
use std::io::Read;

struct OsRandom(std::fs::File);

impl RandomSource for OsRandom {
    fn fill(&mut self, dest: &mut [u8]) -> Result<(), RandomError> {
        self.0.read_exact(dest).map_err(|_| RandomError)
    }
}

let mut rng = OsRandom(std::fs::File::open("/dev/urandom").unwrap());
let (pk, sk) = keypair(&mut rng).unwrap();
let (ct, ss) = encapsulate(&pk, &mut rng).unwrap();
assert_eq!(decapsulate(&sk, &ct).as_bytes(), ss.as_bytes());
```

`keypair_from_seeds` and `encapsulate_with` take the randomness as
arguments.
`PublicKey`, `SecretKey`, and `Ciphertext` convert to and from bytes
with `as_bytes` and `from_bytes`.

## Implementation options

The crate selects the implementation at compile time from the target
features:

* `aes`: AES-NI for the `aes` schemes.
* `aes` and `vaes`: VAES for the `aes` schemes.
* `avx2`: four-way SHAKE128 for the `shake` schemes.
* None of these: a portable implementation.

To build for the features of the host CPU:

```sh
RUSTFLAGS="-C target-cpu=native" cargo build --release
```

## Testing

To run the unit tests, the KATs, and the implicit rejection tests:

```sh
cargo test
```

To compare against the reference implementation, build its drivers from
a checkout of [3], then run the oracle tests:

```sh
tools/oracle/build.sh path/to/PQCrypto-LWEKE /tmp/frodo-oracle
FRODOKEM_ORACLE=/tmp/frodo-oracle cargo test -- --ignored oracle
```

To run the timing test on decapsulation:

```sh
cargo test --release -- --ignored timing
```

To run the benchmark:

```sh
RUSTFLAGS="-C target-cpu=native" cargo bench --bench kem
```

To regenerate the KAT digests:

```sh
python3 testdata/kat/generate.py path/to/PQCrypto-LWEKE
```

## References

[1] Patrick Longa, Joppe W. Bos, Stephan Ehlen, and Douglas Stebila,
"FrodoKEM: key encapsulation from learning with errors".
Internet-Draft IRTF CFRG, 2026.
<https://datatracker.ietf.org/doc/draft-longa-cfrg-frodokem/>

[2] Lewis Glabush, Patrick Longa, Michael Naehrig, Chris Peikert,
Douglas Stebila, and Fernando Virdia, "FrodoKEM: A CCA-Secure Learning
With Errors Key Encapsulation Mechanism".
IACR Communications in Cryptology, 2025.
<https://doi.org/10.62056/ayivom2hd>

[3] Microsoft, PQCrypto-LWEKE, commit `e1edeb3`.
<https://github.com/microsoft/PQCrypto-LWEKE>
