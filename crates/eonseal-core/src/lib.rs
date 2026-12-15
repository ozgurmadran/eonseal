//! `eonseal-core`: quantum-resistant encryption of files and data blobs at rest.
//!
//! The file format is age v1 (`age-encryption.org/v1`). The only cryptography of this crate is one age
//! recipient type, `eonseal-h3-v1`: a triple-hybrid KEM of X25519, ML-KEM-1024 and FrodoKEM-1344-SHAKE.
//! The binding design is INTENT.md in the repository root.

#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects
    )
)]

pub mod consts;
mod errmap;
mod error;
mod file;
pub mod foreign;
mod fsutil;
#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub mod fuzzing;
mod hybrid3;
mod identity;
mod inspect;
mod keyfile;
mod limits;
mod recipient;
mod rng;
mod secret;
mod stream;

#[cfg(test)]
mod k2_tests;
#[cfg(test)]
mod k5_tests;

pub use error::{Detail, Error, KeyFileError, PolicyError};
pub use file::{
    decrypt_file, decrypt_file_with_policy, decrypt_to_file, encrypt_file, encrypt_to_file,
    rekey_file, rekey_file_with,
};
pub use foreign::{DecryptPolicy, ForeignIdentity};
pub use fsutil::{Overwrite, TEMP_PREFIX};
pub use identity::Identity;
pub use inspect::{InspectReport, inspect};
pub use recipient::Recipient;
pub use secrecy::SecretString;
pub use stream::{
    DecryptOptions, EncryptWriter, OutputFormat, decrypt_stream, decrypt_stream_with,
    decrypt_to_writer, encrypt_stream, encrypt_stream_as, encrypt_to_writer,
};
