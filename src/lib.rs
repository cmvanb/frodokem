#![forbid(unsafe_code)]

#[macro_use]
mod api;
mod aes;
mod ct;
mod encoding;
mod keccak;
mod kem;
mod matrix;
mod params;
mod sample;

#[cfg(test)]
mod kat;
#[cfg(test)]
mod testutil;

pub trait RandomSource {
    fn fill(&mut self, dest: &mut [u8]) -> Result<(), RandomError>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RandomError;

impl core::fmt::Display for RandomError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("random source failed")
    }
}

impl std::error::Error for RandomError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LengthError;

impl core::fmt::Display for LengthError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("input has the wrong length")
    }
}

impl std::error::Error for LengthError {}

fn zeroed<const N: usize>() -> Box<[u8; N]> {
    vec![0u8; N].into_boxed_slice().try_into().unwrap()
}

fn boxed<const N: usize>(bytes: &[u8]) -> Result<Box<[u8; N]>, LengthError> {
    if bytes.len() != N {
        return Err(LengthError);
    }
    let mut out = zeroed::<N>();
    out.copy_from_slice(bytes);
    Ok(out)
}

parameter_set!(salted frodo640_shake, Frodo640Shake);
