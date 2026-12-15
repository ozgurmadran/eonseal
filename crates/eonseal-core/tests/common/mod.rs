//! Helpers shared by the integration tests. Each test binary uses a different subset.

#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::HashSet;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, OnceLock};

use age::EncryptError;
use age_core::format::{FileKey, Stanza};
use eonseal_core::{Identity, Recipient, SecretString, TEMP_PREFIX};

/// A generated identity, shared by all tests of one binary.
pub fn identity() -> &'static Identity {
    static ID: OnceLock<Identity> = OnceLock::new();
    ID.get_or_init(|| Identity::generate().unwrap())
}

/// A second generated identity.
pub fn other_identity() -> &'static Identity {
    static ID: OnceLock<Identity> = OnceLock::new();
    ID.get_or_init(|| Identity::generate().unwrap())
}

/// Deterministic test plaintext.
pub fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(pattern_byte).collect()
}

pub fn pattern_byte(i: usize) -> u8 {
    u8::try_from(i.wrapping_mul(31).wrapping_add(7) % 251).unwrap()
}

/// Encrypts `plaintext` to eonseal recipients through the stream API.
pub fn encrypt(plaintext: &[u8], rs: &[Recipient]) -> Vec<u8> {
    let mut w = eonseal_core::encrypt_stream(Vec::new(), rs).unwrap();
    w.write_all(plaintext).unwrap();
    w.finish().unwrap()
}

/// Encrypts `plaintext` with age directly, to recipients of any type (for foreign and policy tests).
pub fn encrypt_with_age(plaintext: &[u8], rs: &[&dyn age::Recipient]) -> Vec<u8> {
    let encryptor = age::Encryptor::with_recipients(rs.iter().copied()).unwrap();
    let mut out = Vec::new();
    let mut w = encryptor.wrap_output(&mut out).unwrap();
    w.write_all(plaintext).unwrap();
    w.finish().unwrap();
    out
}

/// Decrypts through the stream API, reading to the end.
pub fn decrypt(bytes: &[u8], ids: &[Identity]) -> Result<Vec<u8>, eonseal_core::Error> {
    let mut r = eonseal_core::decrypt_stream(bytes, ids)?;
    let mut out = Vec::new();
    match r.read_to_end(&mut out) {
        Ok(_) => Ok(out),
        Err(e) => Err(eonseal_core::Error::Io(e)),
    }
}

/// A test-only recipient that writes `count` stanzas with the given tag and an empty label set. It produces
/// stanza types that this build cannot encrypt to (X25519, SSH) and large stanza counts cheaply.
pub struct TagRecipient {
    pub tag: &'static str,
    pub count: usize,
}

impl age::Recipient for TagRecipient {
    fn wrap_file_key(
        &self,
        _file_key: &FileKey,
    ) -> Result<(Vec<Stanza>, HashSet<String>), EncryptError> {
        let stanzas = (0..self.count)
            .map(|_| Stanza {
                tag: self.tag.to_owned(),
                args: vec![],
                body: vec![0; 16],
            })
            .collect();
        Ok((stanzas, HashSet::new()))
    }
}

/// A fresh, empty directory for one test.
pub fn scratch_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("eonseal-it-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// Leftover temporary files in `dir` (INTENT.md K7).
pub fn leftovers(dir: &Path) -> Vec<String> {
    fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with(TEMP_PREFIX))
        .collect()
}

pub fn testdata(rel: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata")
        .join(rel)
}

/// scrypt at log N = 20 needs about 1 GiB: run such steps one at a time within a test binary.
pub fn scrypt_lock() -> MutexGuard<'static, ()> {
    static LOCK: Mutex<()> = Mutex::new(());
    LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

/// The T4b throwaway identity (THROWAWAY TEST KEY — NEVER USE), loaded from a private copy.
pub fn t4b_identity() -> Identity {
    let copy = std::env::temp_dir().join(format!(
        "eonseal-t4b-copy-{}-{:?}.eonseal",
        std::process::id(),
        std::thread::current().id()
    ));
    fs::copy(testdata("t4b/identity.eonseal"), &copy).unwrap();
    make_private(&copy);
    let _guard = scrypt_lock();
    let id = Identity::load(
        &copy,
        SecretString::from("THROWAWAY TEST KEY - NEVER USE - eonseal T4b"),
    )
    .unwrap();
    fs::remove_file(&copy).unwrap();
    id
}

#[cfg(unix)]
pub fn make_private(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}

#[cfg(not(unix))]
pub fn make_private(_path: &Path) {}
