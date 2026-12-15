//! The one place where age's errors become [`Error`]s (PLAN.md §3.4).
//!
//! Every mapping has a test below. age reports stream problems as `io::Error`s; eonseal's own format and
//! limit violations travel through age inside such errors and are recognized by their payload type.

use std::io;

use age::{DecryptError, EncryptError};

use crate::error::{Error, PolicyError};
use crate::identity::{DecapsulationFailed, FormatViolation};
use crate::limits::HeaderTooLarge;
use crate::recipient::EncapsulationFailed;

/// Maps an error from `age::Decryptor::new_buffered` or `Decryptor::decrypt`.
pub(crate) fn decrypt_error(e: DecryptError) -> Error {
    match e {
        DecryptError::NoMatchingKeys => Error::NoMatchingKey,
        DecryptError::InvalidHeader => Error::corrupted("invalid header"),
        DecryptError::InvalidMac => Error::corrupted("the header MAC does not verify"),
        DecryptError::UnknownFormat => Error::corrupted("unknown age format version"),
        DecryptError::DecryptionFailed => Error::corrupted("a recipient stanza failed to decrypt"),
        DecryptError::Io(e) => read_error(e),
        // Only scrypt and encrypted identity files produce these; the policy refuses scrypt files before
        // decryption, and eonseal passes no encrypted age identities.
        DecryptError::ExcessiveWork { .. } => {
            Error::internal("unexpected scrypt work factor error")
        }
        DecryptError::KeyDecryptionFailed => Error::internal("unexpected encrypted identity error"),
        _ => Error::internal("unexpected age decryption error"),
    }
}

/// Maps an I/O error that came out of age while it read the header or the payload.
pub(crate) fn read_error(e: io::Error) -> Error {
    if let Some(inner) = e.get_ref() {
        if let Some(violation) = inner.downcast_ref::<FormatViolation>() {
            return Error::corrupted(violation.0);
        }
        if inner.is::<HeaderTooLarge>() {
            return Error::corrupted("the header is larger than 9 MiB");
        }
        if let Some(failure) = inner.downcast_ref::<DecapsulationFailed>() {
            return Error::internal(failure.to_string());
        }
    }
    match e.kind() {
        // age: a chunk or the armor failed to verify ("decryption error") or the file ended early
        // ("age file is truncated").
        io::ErrorKind::InvalidData | io::ErrorKind::UnexpectedEof => {
            Error::corrupted(e.to_string())
        }
        _ => Error::Io(e),
    }
}

/// Maps an error from `age::Encryptor::with_recipients` or the encrypting writer.
pub(crate) fn encrypt_error(e: EncryptError) -> Error {
    match e {
        EncryptError::IncompatibleRecipients { .. } | EncryptError::MixedRecipientAndPassphrase => {
            Error::Policy(PolicyError::MixedRecipients)
        }
        EncryptError::MissingRecipients => Error::Policy(PolicyError::NoRecipients),
        EncryptError::Io(e) => {
            match e
                .get_ref()
                .and_then(|inner| inner.downcast_ref::<EncapsulationFailed>())
            {
                Some(failure) => Error::internal(failure.to_string()),
                None => Error::Io(e),
            }
        }
        _ => Error::internal("unexpected age encryption error"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    fn corrupted(e: &Error) -> bool {
        matches!(e, Error::Corrupted(_))
    }

    fn internal(e: &Error) -> bool {
        matches!(e, Error::Internal(_))
    }

    #[test]
    fn k7_decrypt_error_mapping() {
        assert!(matches!(
            decrypt_error(DecryptError::NoMatchingKeys),
            Error::NoMatchingKey
        ));
        assert!(corrupted(&decrypt_error(DecryptError::InvalidHeader)));
        assert!(corrupted(&decrypt_error(DecryptError::InvalidMac)));
        assert!(corrupted(&decrypt_error(DecryptError::UnknownFormat)));
        assert!(corrupted(&decrypt_error(DecryptError::DecryptionFailed)));
        assert!(internal(&decrypt_error(DecryptError::ExcessiveWork {
            required: 30,
            target: 20
        })));
        assert!(internal(&decrypt_error(DecryptError::KeyDecryptionFailed)));
    }

    #[test]
    fn k7_read_error_mapping() {
        let format = io::Error::new(
            io::ErrorKind::InvalidData,
            FormatViolation("more than 256 stanzas"),
        );
        match decrypt_error(DecryptError::Io(format)) {
            Error::Corrupted(d) => assert_eq!(d.as_str(), "more than 256 stanzas"),
            other => panic!("{other:?}"),
        }
        let limit = io::Error::new(io::ErrorKind::InvalidData, HeaderTooLarge);
        assert!(corrupted(&read_error(limit)));
        let decap = io::Error::other(DecapsulationFailed("ML-KEM decapsulation"));
        assert!(internal(&read_error(decap)));
        let chunk = io::Error::new(io::ErrorKind::InvalidData, "decryption error");
        assert!(corrupted(&read_error(chunk)));
        let truncated = io::Error::new(io::ErrorKind::UnexpectedEof, "age file is truncated");
        assert!(corrupted(&read_error(truncated)));
        let disk = io::Error::new(io::ErrorKind::PermissionDenied, "denied");
        assert!(matches!(read_error(disk), Error::Io(_)));
    }

    #[test]
    fn k7_encrypt_error_mapping() {
        let incompatible = EncryptError::IncompatibleRecipients {
            l_labels: HashSet::from(["eonseal-h3".to_owned()]),
            r_labels: HashSet::new(),
        };
        assert!(matches!(
            encrypt_error(incompatible),
            Error::Policy(PolicyError::MixedRecipients)
        ));
        assert!(matches!(
            encrypt_error(EncryptError::MixedRecipientAndPassphrase),
            Error::Policy(PolicyError::MixedRecipients)
        ));
        assert!(matches!(
            encrypt_error(EncryptError::MissingRecipients),
            Error::Policy(PolicyError::NoRecipients)
        ));
        let encap = io::Error::other(EncapsulationFailed("FrodoKEM encapsulation"));
        assert!(internal(&encrypt_error(EncryptError::Io(encap))));
        let disk = io::Error::new(io::ErrorKind::StorageFull, "full");
        assert!(matches!(
            encrypt_error(EncryptError::Io(disk)),
            Error::Io(_)
        ));
    }
}
