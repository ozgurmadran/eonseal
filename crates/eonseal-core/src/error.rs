//! The error model of `eonseal-core` (PLAN.md §3.4, INTENT.md K7).
//!
//! `Display` texts are short English sentences. They never contain secret material, and they never contain
//! internal positions or offsets: those go into a [`Detail`], which the CLI shows only with `--verbose`.

use std::fmt;

/// Every error that `eonseal-core` returns.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// No identity opened any stanza of the file. CLI exit code 3.
    #[error("no matching key: the file is not encrypted to any of the given identities")]
    NoMatchingKey,

    /// The file is corrupted or has been modified: header, MAC, chunk, truncation, a stanza format error, or a
    /// resource limit (more than 256 stanzas, a header over 9 MiB). CLI exit code 4.
    #[error("the file is corrupted or has been modified")]
    Corrupted(Detail),

    /// An identity or public key file is invalid. CLI exit code 5.
    #[error(transparent)]
    KeyFile(#[from] KeyFileError),

    /// The operation is refused by policy. CLI exit code 6.
    #[error(transparent)]
    Policy(#[from] PolicyError),

    /// A file system or stream error. CLI exit code 1.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Something unexpected happened inside a dependency. CLI exit code 1.
    #[error("internal error")]
    Internal(Detail),
}

impl Error {
    /// Internal details of the error, for `--verbose` output only (INTENT.md K7). Never secret.
    #[must_use]
    pub fn detail(&self) -> Option<&str> {
        match self {
            Error::Corrupted(d) | Error::Internal(d) => Some(d.as_str()),
            _ => None,
        }
    }

    pub(crate) fn corrupted(detail: impl Into<String>) -> Self {
        Error::Corrupted(Detail(detail.into()))
    }

    pub(crate) fn internal(detail: impl Into<String>) -> Self {
        Error::Internal(Detail(detail.into()))
    }
}

/// A non-secret description of where an error happened, shown only with `--verbose`.
#[derive(Clone, PartialEq, Eq)]
pub struct Detail(String);

impl Detail {
    /// The detail text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Detail {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.0, f)
    }
}

/// Errors in identity files, public key files and passphrases.
///
/// No variant says which component key failed a check (INTENT.md K5).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum KeyFileError {
    /// The identity file is not a valid eonseal identity file.
    #[error("invalid identity file")]
    InvalidIdentity,

    /// The passphrase is wrong, or the identity file is corrupted.
    #[error("wrong passphrase, or the identity file is corrupted")]
    WrongPassphraseOrCorrupt,

    /// The identity file asks for a scrypt work factor above the fixed maximum of 20.
    #[error("the identity file requires a scrypt work factor above the maximum of 20")]
    ExcessiveWorkFactor,

    /// The component keys of the identity do not belong together (INTENT.md K5 load checks).
    #[error("the identity failed its consistency checks")]
    InconsistentIdentity,

    /// The key file is readable by others than its owner (Unix; INTENT.md K5).
    #[error(
        "key file permissions are too broad: it must be accessible by its owner only (mode 0600)"
    )]
    Permissions,

    /// A new passphrase is empty or shorter than 12 characters (INTENT.md K5).
    #[error("the passphrase must have at least 12 characters")]
    WeakPassphrase,

    /// The public key file is invalid. The reason is public information.
    #[error("invalid public key file: {0}")]
    InvalidPublicKey(&'static str),

    /// An age identity file given for foreign or legacy decryption is invalid.
    #[error("invalid age identity file")]
    InvalidAgeIdentity,
}

/// Operations refused by policy.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum PolicyError {
    /// Encryption needs at least one recipient.
    #[error("no recipients given")]
    NoRecipients,

    /// Encryption refuses more than 255 recipients (INTENT.md K2; age adds a grease stanza).
    #[error("too many recipients: at most 255 are allowed")]
    TooManyRecipients,

    /// eonseal-h3 recipients cannot be combined with any other recipient type (INTENT.md K2).
    #[error("eonseal-h3 recipients cannot be combined with other recipient types")]
    MixedRecipients,

    /// The file has age post-quantum stanzas and foreign decryption was not allowed.
    #[error(
        "the file is encrypted to age post-quantum recipients; decrypting it requires --allow-foreign-decrypt"
    )]
    ForeignStanza,

    /// The file has age X25519 stanzas and legacy decryption was not allowed.
    #[error(
        "the file is encrypted to age X25519 recipients; decrypting it requires --allow-legacy-decrypt"
    )]
    LegacyStanza,

    /// The file is passphrase-encrypted; eonseal decrypts passphrase-encrypted files only as identity files.
    #[error("the file is passphrase-encrypted (scrypt); eonseal does not decrypt such files")]
    ScryptStanza,

    /// The file has SSH stanzas; SSH identities are not supported (INTENT.md K1).
    #[error("the file is encrypted to SSH recipients; SSH identities are not supported")]
    SshStanza,
}
