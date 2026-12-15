//! A fixed-size heap buffer for secret key bytes (INTENT.md §7 rule 4).

use std::fmt;

use zeroize::{Zeroize, ZeroizeOnDrop};

/// Exactly `N` secret bytes on the heap, wiped on drop. `Debug` never shows the contents.
pub(crate) struct SecretBytes<const N: usize>(Box<[u8; N]>);

impl<const N: usize> SecretBytes<N> {
    /// A copy of `src`, or `None` if `src` is not exactly `N` bytes long.
    pub(crate) fn from_slice(src: &[u8]) -> Option<Self> {
        if src.len() != N {
            return None;
        }
        let mut out = Self(Box::new([0u8; N]));
        for (d, s) in out.0.iter_mut().zip(src) {
            *d = *s;
        }
        Some(out)
    }

    pub(crate) fn as_array(&self) -> &[u8; N] {
        &self.0
    }

    pub(crate) fn as_slice(&self) -> &[u8] {
        self.0.as_slice()
    }

    #[cfg(test)]
    pub(crate) fn as_mut_slice(&mut self) -> &mut [u8] {
        self.0.as_mut_slice()
    }
}

impl<const N: usize> Zeroize for SecretBytes<N> {
    fn zeroize(&mut self) {
        self.0.as_mut_slice().zeroize();
    }
}

impl<const N: usize> Drop for SecretBytes<N> {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl<const N: usize> ZeroizeOnDrop for SecretBytes<N> {}

impl<const N: usize> fmt::Debug for SecretBytes<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretBytes<{N}>([REDACTED])")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn k5_secret_bytes_debug_hides_contents() {
        let s = SecretBytes::<4>::from_slice(&[0xde, 0xad, 0xbe, 0xef]).unwrap();
        let dbg = format!("{s:?}");
        assert_eq!(dbg, "SecretBytes<4>([REDACTED])");
        assert!(SecretBytes::<4>::from_slice(&[1, 2, 3]).is_none());
    }
}
