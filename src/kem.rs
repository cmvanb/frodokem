use crate::ct::{equal_mask, select, wipe};
use crate::encoding::{decode, encode, pack, unpack};
use crate::keccak::Xof;
use crate::matrix::{
    GenA, NBAR, mul_add_as_plus_e, mul_add_sa_plus_e, mul_add_sb_plus_e, mul_bs,
};
use crate::params::{LEN_A, Params};
use crate::sample::sample;

const KEYGEN_DOMAIN: u8 = 0x5f;
const ENCAPS_DOMAIN: u8 = 0x96;

fn noise<P: Params>(domain: u8, seed_se: &[u8], count: usize) -> Vec<u16> {
    let mut bytes = vec![0u8; 2 * count];
    P::Xof::digest(&mut bytes, &[&[domain], seed_se]);
    let mut values: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect();
    wipe(&mut bytes);
    sample(&mut values, P::CDF);
    values
}

fn generator<P: Params>(seed_a: &[u8]) -> P::Gen {
    P::Gen::new(seed_a.try_into().unwrap())
}

pub(crate) fn keypair<P: Params>(
    s: &[u8],
    seed_se: &[u8],
    z: &[u8],
    pk: &mut [u8],
    sk: &mut [u8],
) {
    let n_nbar = P::N * NBAR;
    let (seed_a, pk_b) = pk.split_at_mut(LEN_A);
    P::Xof::digest(seed_a, &[z]);
    let mut r = noise::<P>(KEYGEN_DOMAIN, seed_se, 2 * n_nbar);
    let (s_t, e) = r.split_at(n_nbar);
    let mut b = vec![0u16; n_nbar];
    mul_add_as_plus_e(&mut generator::<P>(seed_a), P::N, s_t, e, &mut b);
    pack(&b, P::D, pk_b);

    let (sk_s, rest) = sk.split_at_mut(P::LEN_SEC);
    let (sk_pk, rest) = rest.split_at_mut(P::PK_BYTES);
    let (sk_s_t, sk_pkh) = rest.split_at_mut(2 * n_nbar);
    sk_s.copy_from_slice(s);
    sk_pk.copy_from_slice(pk);
    for (bytes, value) in sk_s_t.chunks_exact_mut(2).zip(s_t) {
        bytes.copy_from_slice(&value.to_le_bytes());
    }
    P::Xof::digest(sk_pkh, &[pk]);
    wipe(&mut r);
}

fn encrypt<P: Params>(pk: &[u8], mu: &[u8], seed_se: &[u8], c1c2: &mut [u8]) {
    let n_nbar = P::N * NBAR;
    let (seed_a, pk_b) = pk.split_at(LEN_A);
    let mut r = noise::<P>(ENCAPS_DOMAIN, seed_se, 2 * n_nbar + NBAR * NBAR);
    let (s_p, rest) = r.split_at(n_nbar);
    let (e_p, e_pp) = rest.split_at(n_nbar);
    let (c1, c2) = c1c2.split_at_mut(P::C1_BYTES);

    let mut b_p = vec![0u16; n_nbar];
    mul_add_sa_plus_e(&mut generator::<P>(seed_a), P::N, s_p, e_p, &mut b_p);
    pack(&b_p, P::D, c1);

    let mut b = vec![0u16; n_nbar];
    unpack(pk_b, P::D, &mut b);
    let mut v = [0u16; NBAR * NBAR];
    mul_add_sb_plus_e(P::N, s_p, &b, e_pp, &mut v);
    let mut encoded = [0u16; NBAR * NBAR];
    encode(mu, P::B, P::D, &mut encoded);
    for (value, offset) in v.iter_mut().zip(encoded) {
        *value = value.wrapping_add(offset);
    }
    pack(&v, P::D, c2);

    wipe(&mut r);
    wipe(&mut v);
    wipe(&mut encoded);
}

fn derive<P: Params>(pkh: &[u8], mu: &[u8], salt: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; P::LEN_SE + P::LEN_SEC];
    P::Xof::digest(&mut out, &[pkh, mu, salt]);
    out
}

pub(crate) fn encapsulate<P: Params>(
    pk: &[u8],
    mu: &[u8],
    salt: &[u8],
    ct: &mut [u8],
    ss: &mut [u8],
) {
    let mut pkh = vec![0u8; P::LEN_SEC];
    P::Xof::digest(&mut pkh, &[pk]);
    let mut seeds = derive::<P>(&pkh, mu, salt);
    let (seed_se, k) = seeds.split_at(P::LEN_SE);
    let (c1c2, ct_salt) = ct.split_at_mut(P::C1_BYTES + P::C2_BYTES);
    encrypt::<P>(pk, mu, seed_se, c1c2);
    ct_salt.copy_from_slice(salt);
    P::Xof::digest(ss, &[ct, k]);
    wipe(&mut seeds);
}

pub(crate) fn decapsulate<P: Params>(sk: &[u8], ct: &[u8], ss: &mut [u8]) {
    let n_nbar = P::N * NBAR;
    let (s, rest) = sk.split_at(P::LEN_SEC);
    let (pk, rest) = rest.split_at(P::PK_BYTES);
    let (s_t_bytes, pkh) = rest.split_at(2 * n_nbar);
    let (c1c2, salt) = ct.split_at(P::C1_BYTES + P::C2_BYTES);
    let (c1, c2) = c1c2.split_at(P::C1_BYTES);

    let mut s_t: Vec<u16> = s_t_bytes
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect();
    let mut b_p = vec![0u16; n_nbar];
    unpack(c1, P::D, &mut b_p);
    let mut c = [0u16; NBAR * NBAR];
    unpack(c2, P::D, &mut c);
    let mut m = [0u16; NBAR * NBAR];
    mul_bs(P::N, &b_p, &s_t, &mut m);
    for (value, c_value) in m.iter_mut().zip(c) {
        *value = c_value.wrapping_sub(*value);
    }
    let mut mu = vec![0u8; P::LEN_SEC];
    decode(&m, P::B, P::D, &mut mu);

    let mut seeds = derive::<P>(pkh, &mu, salt);
    let (seed_se, k) = seeds.split_at(P::LEN_SE);
    let mut c1c2_prime = vec![0u8; c1c2.len()];
    encrypt::<P>(pk, &mu, seed_se, &mut c1c2_prime);
    let mut k_hat = vec![0u8; P::LEN_SEC];
    select(equal_mask(c1c2, &c1c2_prime), k, s, &mut k_hat);
    P::Xof::digest(ss, &[ct, &k_hat]);

    wipe(&mut s_t);
    wipe(&mut m);
    wipe(&mut mu);
    wipe(&mut seeds);
    wipe(&mut c1c2_prime);
    wipe(&mut k_hat);
}
