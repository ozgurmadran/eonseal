//! T4b: frozen end-to-end vectors (INTENT.md T4b). A throwaway identity and files encrypted to it were generated
//! once by `t4b_generate_frozen_vectors` and committed to testdata/t4b/. Every later version must decrypt them to
//! the expected plaintext. `aws-lc-rs` has no deterministic ML-KEM encapsulation, so they cannot be regenerated
//! identically: never regenerate them for an existing format version.
//!
//! THROWAWAY TEST KEY — NEVER USE. The passphrase below is public on purpose.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::fs;
use std::io::{Read, Write};
use std::iter;
use std::path::{Path, PathBuf};

use age::armor::{ArmoredReader, ArmoredWriter, Format};
use age::{Decryptor, Encryptor};
use eonseal_core::{Identity, Recipient, SecretString};

const T4B_PASSPHRASE: &str = "THROWAWAY TEST KEY - NEVER USE - eonseal T4b";

fn t4b_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../testdata/t4b")
}

fn short_plaintext() -> Vec<u8> {
    b"eonseal T4b frozen vector\n".to_vec()
}

/// 150,000 bytes: more than two 64 KiB STREAM chunks.
fn multichunk_plaintext() -> Vec<u8> {
    (0u32..150_000)
        .map(|i| u8::try_from(i.wrapping_mul(31).wrapping_add(7) % 251).unwrap())
        .collect()
}

/// (file name, expected plaintext, armored?)
fn vectors() -> Vec<(&'static str, Vec<u8>, bool)> {
    vec![
        ("empty.age", Vec::new(), false),
        ("short.age", short_plaintext(), false),
        ("multichunk.age", multichunk_plaintext(), false),
        ("short-armored.age", short_plaintext(), true),
        ("two-recipients.age", short_plaintext(), false),
    ]
}

/// The identity file must be private (0600) on Unix, but git checks files out as 0644, so the test loads a
/// private copy.
fn load_frozen_identity() -> Identity {
    let copy = std::env::temp_dir().join(format!("eonseal-t4b-{}.eonseal", std::process::id()));
    fs::copy(t4b_dir().join("identity.eonseal"), &copy).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&copy, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let id = Identity::load(&copy, SecretString::from(T4B_PASSPHRASE)).unwrap();
    fs::remove_file(&copy).unwrap();
    id
}

fn decrypt(bytes: &[u8], id: &Identity) -> Vec<u8> {
    let decryptor = Decryptor::new_buffered(ArmoredReader::new(bytes)).unwrap();
    let mut reader = decryptor
        .decrypt(iter::once(id as &dyn age::Identity))
        .unwrap();
    let mut out = Vec::new();
    reader.read_to_end(&mut out).unwrap();
    out
}

#[test]
fn k2_frozen_vectors_decrypt() {
    let id = load_frozen_identity();
    let pub_text = fs::read_to_string(t4b_dir().join("identity.pub")).unwrap();
    let recipient = Recipient::parse_armored(&pub_text).unwrap();
    assert_eq!(recipient.to_bytes(), id.to_recipient().to_bytes());
    for (name, expected, armored) in vectors() {
        let bytes = fs::read(t4b_dir().join(name)).unwrap();
        assert_eq!(
            bytes.starts_with(b"-----BEGIN AGE ENCRYPTED FILE-----"),
            armored,
            "{name}"
        );
        assert_eq!(decrypt(&bytes, &id), expected, "{name}");
    }
}

fn encrypt_to(recipients: &[&Recipient], plaintext: &[u8], armored: bool) -> Vec<u8> {
    let encryptor =
        Encryptor::with_recipients(recipients.iter().map(|r| *r as &dyn age::Recipient)).unwrap();
    let mut out = Vec::new();
    let format = if armored {
        Format::AsciiArmor
    } else {
        Format::Binary
    };
    let armor = ArmoredWriter::wrap_output(&mut out, format).unwrap();
    let mut w = encryptor.wrap_output(armor).unwrap();
    w.write_all(plaintext).unwrap();
    w.finish().unwrap().finish().unwrap();
    out
}

fn write_new(path: &Path, bytes: &[u8]) {
    assert!(
        !path.exists(),
        "{} exists; frozen vectors are never regenerated",
        path.display()
    );
    fs::write(path, bytes).unwrap();
}

/// Run once, by hand: `cargo test -p eonseal-core --test t4b_frozen -- --ignored t4b_generate_frozen_vectors`.
#[test]
#[ignore = "generates the committed frozen vectors; run by hand only"]
fn t4b_generate_frozen_vectors() {
    let dir = t4b_dir();
    fs::create_dir_all(&dir).unwrap();
    let id = Identity::generate().unwrap();
    let id_path = dir.join("identity.eonseal");
    assert!(!id_path.exists());
    id.save(&id_path, SecretString::from(T4B_PASSPHRASE))
        .unwrap();
    let me = id.to_recipient();
    write_new(&dir.join("identity.pub"), me.to_armored().as_bytes());
    // A second recipient whose identity is not kept.
    let other = Identity::generate().unwrap().to_recipient();
    for (name, plaintext, armored) in vectors() {
        let recipients: Vec<&Recipient> = if name == "two-recipients.age" {
            vec![&other, &me]
        } else {
            vec![&me]
        };
        write_new(
            &dir.join(name),
            &encrypt_to(&recipients, &plaintext, armored),
        );
    }
}
