//! Randomness (INTENT.md K8): the single place that builds the operating system RNG.
//!
//! The code uses only this RNG and `aws-lc-rs`'s own DRBG. `rand_core` 0.10 has no `OsRng`; the OS RNG is
//! `getrandom::SysRng`, wrapped as `UnwrapErr` for APIs that need an infallible `CryptoRng`.

use getrandom::SysRng;
use rand_core::UnwrapErr;

/// Returns the operating system RNG as an infallible `CryptoRng`.
///
/// An OS RNG failure panics inside `UnwrapErr`. This is the only accepted panic in `eonseal-core`, because no
/// safe fallback exists (INTENT.md K8, §7 rule 2).
pub(crate) fn os() -> UnwrapErr<SysRng> {
    UnwrapErr(SysRng)
}

#[cfg(test)]
mod tests {
    use rand_core::Rng;

    #[test]
    fn k8_os_rng_fills_bytes() {
        let mut a = [0u8; 32];
        let mut b = [0u8; 32];
        super::os().fill_bytes(&mut a);
        super::os().fill_bytes(&mut b);
        assert_ne!(a, [0u8; 32]);
        assert_ne!(a, b);
    }
}
