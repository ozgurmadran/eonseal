//! Foreign (age post-quantum) and legacy (age X25519) decryption, only behind explicit opt-in (FR-9,
//! INTENT.md K2 and §5, PLAN.md §5.9).
//!
//! The identities come from plaintext age identity files as `age-keygen` writes them. They are parsed with age's
//! own API (`age::IdentityFile`), never by eonseal code.

use std::fmt;
use std::fs::File;
use std::io::Read;
use std::path::Path;

use age::DecryptError;
use age_core::format::{FileKey, Stanza};
use secrecy::{ExposeSecret, SecretString};
use zeroize::Zeroizing;

use crate::consts::MAX_STANZAS;
use crate::error::{Error, KeyFileError};
use crate::fsutil;
use crate::identity::format_violation;

/// age's own size limit for identity files.
const MAX_AGE_IDENTITY_FILE: u64 = 16 * 1024 * 1024;

/// Which non-eonseal stanzas decryption accepts. The default accepts only `eonseal-h3-v1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DecryptPolicy {
    /// Only `eonseal-h3-v1` stanzas (the default).
    #[default]
    EonsealOnly,
    /// Also age post-quantum stanzas (`--allow-foreign-decrypt`).
    AllowForeign,
    /// Also age X25519 stanzas (`--allow-legacy-decrypt`).
    AllowLegacy,
    /// Both of the above.
    AllowBoth,
}

impl DecryptPolicy {
    /// Builds the policy from the two CLI opt-in flags.
    #[must_use]
    pub fn from_flags(allow_foreign: bool, allow_legacy: bool) -> Self {
        match (allow_foreign, allow_legacy) {
            (false, false) => Self::EonsealOnly,
            (true, false) => Self::AllowForeign,
            (false, true) => Self::AllowLegacy,
            (true, true) => Self::AllowBoth,
        }
    }

    /// Whether age post-quantum stanzas are accepted.
    #[must_use]
    pub fn allows_foreign(self) -> bool {
        matches!(self, Self::AllowForeign | Self::AllowBoth)
    }

    /// Whether age X25519 stanzas are accepted.
    #[must_use]
    pub fn allows_legacy(self) -> bool {
        matches!(self, Self::AllowLegacy | Self::AllowBoth)
    }
}

/// The identities of one plaintext age identity file (age X25519 and age post-quantum keys).
///
/// Secret. `Debug` shows nothing; the keys are wiped by age when dropped.
pub struct ForeignIdentity {
    inner: Vec<Box<dyn age::Identity + Send + Sync>>,
}

impl ForeignIdentity {
    /// Parses the contents of an age identity file with age's API.
    pub fn parse(contents: &SecretString) -> Result<Self, Error> {
        Self::parse_bytes(contents.expose_secret().as_bytes())
    }

    /// Reads an age identity file. On Unix the file must not be accessible by group or others (INTENT.md K5).
    pub fn load(path: &Path) -> Result<Self, Error> {
        fsutil::check_private_file(path)?;
        let mut buf = Zeroizing::new(Vec::new());
        File::open(path)?
            .take(MAX_AGE_IDENTITY_FILE)
            .read_to_end(&mut buf)?;
        Self::parse_bytes(&buf)
    }

    fn parse_bytes(contents: &[u8]) -> Result<Self, Error> {
        let file = age::IdentityFile::from_buffer(contents)
            .map_err(|_| KeyFileError::InvalidAgeIdentity)?;
        let inner = file
            .into_identities()
            .map_err(|_| KeyFileError::InvalidAgeIdentity)?;
        if inner.is_empty() {
            return Err(KeyFileError::InvalidAgeIdentity.into());
        }
        Ok(Self { inner })
    }
}

impl fmt::Debug for ForeignIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ForeignIdentity { .. }")
    }
}

impl age::Identity for ForeignIdentity {
    fn unwrap_stanza(&self, stanza: &Stanza) -> Option<Result<FileKey, DecryptError>> {
        self.inner.iter().find_map(|id| id.unwrap_stanza(stanza))
    }

    /// The same stanza limit as eonseal's own identity, before any foreign decapsulation (INTENT.md K2).
    fn unwrap_stanzas(&self, stanzas: &[Stanza]) -> Option<Result<FileKey, DecryptError>> {
        if stanzas.len() > MAX_STANZAS {
            return Some(Err(format_violation("more than 256 stanzas")));
        }
        self.inner.iter().find_map(|id| id.unwrap_stanzas(stanzas))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fr9_policy_flags() {
        assert_eq!(DecryptPolicy::default(), DecryptPolicy::EonsealOnly);
        let p = DecryptPolicy::from_flags(true, false);
        assert!(p.allows_foreign() && !p.allows_legacy());
        let p = DecryptPolicy::from_flags(false, true);
        assert!(!p.allows_foreign() && p.allows_legacy());
        let p = DecryptPolicy::from_flags(true, true);
        assert!(p.allows_foreign() && p.allows_legacy());
    }

    #[test]
    fn fr9_invalid_age_identity_rejected() {
        for text in [
            "",
            "# only a comment\n",
            "AGE-SECRET-KEY-1NOTVALID\n",
            "hello\n",
        ] {
            let r = ForeignIdentity::parse(&SecretString::from(text));
            assert!(
                matches!(r, Err(Error::KeyFile(KeyFileError::InvalidAgeIdentity))),
                "{text:?}"
            );
        }
    }

    #[test]
    #[cfg_attr(miri, ignore = "age key generation is too slow under Miri")]
    fn fr9_age_pq_identity_parses_and_debug_hides_it() {
        let id = age::pq::Identity::generate();
        let text = id.to_string();
        let parsed = ForeignIdentity::parse(&text).unwrap();
        let debug = format!("{parsed:?}");
        assert_eq!(debug, "ForeignIdentity { .. }");
    }
}
