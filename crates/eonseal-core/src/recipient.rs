//! Recipients (public keys) of the `eonseal-h3-v1` type: armor, fingerprint and the `age::Recipient` impl.

use std::collections::HashSet;
use std::fmt;
use std::fs::File;
use std::io::{self, Read, Write};
use std::path::Path;
use std::sync::Arc;

use age::EncryptError;
use age_core::format::{FileKey, Stanza};
use age_core::secrecy::ExposeSecret;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use sha2::{Digest, Sha256};

use crate::consts::{FPR_DOMAIN, LABEL, PUBLIC_KEY_LEN, STANZA_TAG};
use crate::error::{Error, KeyFileError};
use crate::fsutil::{self, Overwrite};
use crate::hybrid3::{self, PublicParts};

const BEGIN: &str = "-----BEGIN EONSEAL PUBLIC KEY-----";
const END: &str = "-----END EONSEAL PUBLIC KEY-----";
const VERSION_HEADER: &str = "Version: 1";
const FINGERPRINT_PREFIX: &str = "Fingerprint: ";
const COLUMNS: usize = 64;
/// Enough for the armored public key (about 31.4 KB), so the string never reallocates.
const ARMORED_CAPACITY: usize = 32 * 1024;
/// Public key files larger than this are refused before parsing.
const MAX_PUBLIC_KEY_FILE: u64 = 64 * 1024;

/// An `eonseal-h3-v1` recipient: the public key `pk_X ‖ pk_M ‖ pk_F` (23,120 bytes).
///
/// Public data. `Debug` shows only the fingerprint. Cloning is cheap: the parsed key is shared.
#[derive(Clone)]
pub struct Recipient {
    parts: Arc<PublicParts>,
}

impl Recipient {
    pub(crate) fn from_parts(parts: PublicParts) -> Self {
        Self {
            parts: Arc::new(parts),
        }
    }

    pub(crate) fn parts(&self) -> &PublicParts {
        &self.parts
    }

    /// Parses a public key from raw bytes. Every component is checked (INTENT.md §7.1 item 3).
    pub(crate) fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        PublicParts::from_bytes(bytes)
            .map(Self::from_parts)
            .map_err(|reason| KeyFileError::InvalidPublicKey(reason).into())
    }

    /// The raw public key bytes `pk_X ‖ pk_M ‖ pk_F`.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        self.parts.to_bytes()
    }

    /// Parses an armored public key file (INTENT.md K5, D-3).
    ///
    /// Lines end with LF; CRLF is accepted too. The headers are exactly `Version: 1` and then `Fingerprint: …`,
    /// followed directly by standard padded base64 at 64 columns. The fingerprint is recomputed and must match.
    /// The ML-KEM component is checked with one trial encapsulation, so an invalid key is rejected here and not
    /// halfway through an encryption.
    pub fn parse_armored(s: &str) -> Result<Self, Error> {
        let invalid = |reason: &'static str| Error::from(KeyFileError::InvalidPublicKey(reason));

        let mut lines: Vec<&str> = s.split('\n').collect();
        // A final line break is optional.
        if lines.last() == Some(&"") {
            lines.pop();
        }
        let lines: Vec<&str> = lines
            .into_iter()
            .map(|l| l.strip_suffix('\r').unwrap_or(l))
            .collect();

        let mut it = lines.iter();
        if it.next() != Some(&BEGIN) {
            return Err(invalid("missing BEGIN line"));
        }
        if it.next() != Some(&VERSION_HEADER) {
            return Err(invalid("missing or unsupported Version header"));
        }
        let fingerprint_header = it
            .next()
            .and_then(|l| l.strip_prefix(FINGERPRINT_PREFIX))
            .ok_or_else(|| invalid("missing Fingerprint header"))?;

        let rest: Vec<&str> = it.copied().collect();
        let (end, body) = rest
            .split_last()
            .ok_or_else(|| invalid("missing END line"))?;
        if *end != END {
            return Err(invalid("missing END line, or data after it"));
        }
        let (last, full) = body
            .split_last()
            .ok_or_else(|| invalid("missing base64 data"))?;
        if full.iter().any(|l| l.len() != COLUMNS) || last.is_empty() || last.len() > COLUMNS {
            return Err(invalid("base64 is not wrapped at 64 columns"));
        }
        let encoded: String = body.concat();
        let bytes = STANDARD
            .decode(encoded.as_bytes())
            .map_err(|_| invalid("invalid base64"))?;
        if bytes.len() != PUBLIC_KEY_LEN {
            return Err(invalid("wrong length"));
        }
        // Re-encoding must give the same text, so only the canonical encoding is accepted.
        if STANDARD.encode(&bytes) != encoded {
            return Err(invalid("non-canonical base64"));
        }
        if fingerprint_header != fingerprint_of(&bytes) {
            return Err(invalid("fingerprint does not match the key"));
        }
        Self::from_bytes(&bytes)
    }

    /// The armored public key file (INTENT.md K5, D-3). Lines end with LF, including the last one.
    #[must_use]
    pub fn to_armored(&self) -> String {
        let bytes = self.to_bytes();
        let encoded = STANDARD.encode(&bytes);
        let mut out = String::with_capacity(ARMORED_CAPACITY);
        out.push_str(BEGIN);
        out.push('\n');
        out.push_str(VERSION_HEADER);
        out.push('\n');
        out.push_str(FINGERPRINT_PREFIX);
        out.push_str(&fingerprint_of(&bytes));
        out.push('\n');
        // Base64 is ASCII, so splitting the bytes never splits a character.
        for line in encoded.as_bytes().chunks(COLUMNS) {
            out.push_str(&String::from_utf8_lossy(line));
            out.push('\n');
        }
        out.push_str(END);
        out.push('\n');
        out
    }

    /// The fingerprint: the first 16 bytes of `SHA-256("eonseal.v1/fpr" ‖ pk)` as 32 lowercase hex digits in 8
    /// groups of 4, separated by single spaces (INTENT.md K5).
    #[must_use]
    pub fn fingerprint(&self) -> String {
        fingerprint_of(&self.to_bytes())
    }

    /// Reads and parses an armored public key file (at most 64 KiB), as [`Recipient::parse_armored`].
    pub fn load(path: &Path) -> Result<Self, Error> {
        let mut text = String::new();
        match File::open(path)?
            .take(MAX_PUBLIC_KEY_FILE.saturating_add(1))
            .read_to_string(&mut text)
        {
            Ok(n) if u64::try_from(n).unwrap_or(u64::MAX) > MAX_PUBLIC_KEY_FILE => {
                Err(KeyFileError::InvalidPublicKey("the file is too large").into())
            }
            Ok(_) => Self::parse_armored(&text),
            Err(e) if e.kind() == io::ErrorKind::InvalidData => {
                Err(KeyFileError::InvalidPublicKey("the file is not UTF-8 text").into())
            }
            Err(e) => Err(e.into()),
        }
    }

    /// Writes the armored public key file atomically (INTENT.md K7).
    pub fn save(&self, path: &Path, overwrite: Overwrite) -> Result<(), Error> {
        let armored = self.to_armored();
        fsutil::write_atomic(path, overwrite, |file| {
            Ok(file.write_all(armored.as_bytes())?)
        })
    }
}

/// The fingerprint text of raw public key bytes.
fn fingerprint_of(pk: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(FPR_DOMAIN);
    h.update(pk);
    let digest = h.finalize();
    let mut out = String::with_capacity(39);
    for (i, byte) in digest.iter().take(16).enumerate() {
        if i > 0 && i % 2 == 0 {
            out.push(' ');
        }
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

impl fmt::Debug for Recipient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Recipient")
            .field("fingerprint", &self.fingerprint())
            .finish()
    }
}

/// An encapsulation failure inside `wrap_file_key`, carried through age as an I/O error and mapped back to
/// [`Error::Internal`].
#[derive(Debug, thiserror::Error)]
#[error("eonseal-h3-v1 encapsulation failed: {0}")]
pub(crate) struct EncapsulationFailed(pub(crate) &'static str);

impl age::Recipient for Recipient {
    /// K2 Encap and wrap. Returns one stanza with no arguments and the label set `{"eonseal-h3"}`, so this
    /// recipient type can only be combined with recipients of the same type (INTENT.md K2, label policy).
    fn wrap_file_key(
        &self,
        file_key: &FileKey,
    ) -> Result<(Vec<Stanza>, HashSet<String>), EncryptError> {
        let body = hybrid3::encapsulate(&self.parts, file_key.expose_secret()).map_err(|e| {
            let reason = match e {
                hybrid3::Hybrid3Error::Format(r) | hybrid3::Hybrid3Error::Internal(r) => r,
            };
            EncryptError::Io(std::io::Error::other(EncapsulationFailed(reason)))
        })?;
        let stanza = Stanza {
            tag: STANZA_TAG.to_owned(),
            args: Vec::new(),
            body,
        };
        Ok((vec![stanza], HashSet::from([LABEL.to_owned()])))
    }
}
