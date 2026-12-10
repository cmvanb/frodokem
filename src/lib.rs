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
mod oracle;
#[cfg(test)]
mod rejection;
#[cfg(test)]
mod testutil;
#[cfg(test)]
mod timing;
#[cfg(test)]
mod unsafe_budget;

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

parameter_set!(salted frodo640_aes, Frodo640Aes);
parameter_set!(salted frodo640_shake, Frodo640Shake);
parameter_set!(salted frodo976_aes, Frodo976Aes);
parameter_set!(salted frodo976_shake, Frodo976Shake);
parameter_set!(salted frodo1344_aes, Frodo1344Aes);
parameter_set!(salted frodo1344_shake, Frodo1344Shake);
parameter_set!(ephemeral efrodo640_aes, EFrodo640Aes);
parameter_set!(ephemeral efrodo640_shake, EFrodo640Shake);
parameter_set!(ephemeral efrodo976_aes, EFrodo976Aes);
parameter_set!(ephemeral efrodo976_shake, EFrodo976Shake);
parameter_set!(ephemeral efrodo1344_aes, EFrodo1344Aes);
parameter_set!(ephemeral efrodo1344_shake, EFrodo1344Shake);
