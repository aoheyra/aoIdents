//! Shared helpers for the integration tests.
//!
//! Only deterministic test scaffolding lives here - never production
//! randomness. Each `tests/*.rs` file opts in with `mod common;`.

/// Deterministic splitmix64 PRNG implementing `rand_core` 0.10's
/// infallible `TryRng` (and so `Rng`).
///
/// Non-cryptographic on purpose: tests need reproducible byte streams to
/// feed `Identity::generate`, not entropy. Production code always receives
/// a CSPRNG from its caller. The byte stream is the same splitmix64
/// sequence the crate used under `rand_core` 0.6, so every pinned vector
/// is unchanged.
pub struct TestRng(u64);

/// Marker so deterministic test streams satisfy `CryptoRng`-bounded
/// APIs (the sealed-message ephemeral draw). Production callers pass a
/// real CSPRNG; this impl exists only inside `tests/`.
impl rand_core::TryCryptoRng for TestRng {}

impl TestRng {
    /// A rng with the given state.
    pub fn new(state: u64) -> Self {
        Self(state)
    }

    fn step(&mut self) -> u64 {
        // splitmix64 (Steele, Lea, Flood 2014); test use only.
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
}

impl rand_core::TryRng for TestRng {
    type Error = core::convert::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Ok(self.step() as u32)
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        Ok(self.step())
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
        for chunk in dest.chunks_mut(8) {
            let bytes = self.step().to_le_bytes();
            chunk.copy_from_slice(&bytes[..chunk.len()]);
        }
        Ok(())
    }
}
