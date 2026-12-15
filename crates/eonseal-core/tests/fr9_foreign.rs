//! FR-9: foreign (age post-quantum) and legacy (age X25519) decryption only behind explicit opt-in, with
//! identities parsed by age's own API (INTENT.md K2 and §5, PLAN.md §5.9).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::fs;
use std::io::Read;

use common::{TagRecipient, encrypt_with_age, identity, scratch_dir, testdata};
use eonseal_core::{
    DecryptOptions, DecryptPolicy, Error, ForeignIdentity, KeyFileError, PolicyError, SecretString,
    decrypt_stream_with,
};
use sha2::{Digest, Sha256};

fn decrypt_with(
    bytes: &[u8],
    foreign: &[ForeignIdentity],
    policy: DecryptPolicy,
) -> Result<Vec<u8>, Error> {
    let options = DecryptOptions { foreign, policy };
    let mut r = decrypt_stream_with(bytes, std::slice::from_ref(identity()), &options)?;
    let mut out = Vec::new();
    r.read_to_end(&mut out).map_err(Error::Io)?;
    Ok(out)
}

fn assert_policy(r: Result<Vec<u8>, Error>, want: &PolicyError) {
    match r {
        Err(Error::Policy(p)) => assert_eq!(&p, want),
        other => panic!("expected {want:?}, got {other:?}"),
    }
}

/// A C2SP age test kit vector, copied from the age 0.13.0 crate (testdata/SOURCES.md): headers, a blank line,
/// then the age file.
struct Testkit {
    identity: SecretString,
    payload_sha256: String,
    file: Vec<u8>,
}

fn testkit(name: &str) -> Testkit {
    let raw = fs::read(testdata(&format!("foreign/{name}"))).unwrap();
    let split = raw.windows(2).position(|w| w == b"\n\n").unwrap();
    let head = std::str::from_utf8(&raw[..split]).unwrap();
    let field = |key: &str| {
        head.lines()
            .find_map(|l| l.strip_prefix(key))
            .unwrap()
            .to_owned()
    };
    assert_eq!(field("expect: "), "success");
    Testkit {
        identity: SecretString::from(field("identity: ")),
        payload_sha256: field("payload: "),
        file: raw[split + 2..].to_vec(),
    }
}

fn sha256_hex(data: &[u8]) -> String {
    Sha256::digest(data)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

#[test]
fn fr9_foreign_stanza_requires_opt_in() {
    let pq = age::pq::Identity::generate();
    let file = encrypt_with_age(b"foreign", &[&pq.to_public()]);
    assert_policy(
        decrypt_with(&file, &[], DecryptPolicy::EonsealOnly),
        &PolicyError::ForeignStanza,
    );
    // The legacy opt-in does not cover post-quantum age stanzas.
    assert_policy(
        decrypt_with(&file, &[], DecryptPolicy::AllowLegacy),
        &PolicyError::ForeignStanza,
    );
}

#[test]
fn fr9_foreign_decrypt_with_opt_in() {
    let pq = age::pq::Identity::generate();
    let file = encrypt_with_age(b"foreign", &[&pq.to_public()]);
    let foreign = [ForeignIdentity::parse(&pq.to_string()).unwrap()];
    assert_eq!(
        decrypt_with(&file, &foreign, DecryptPolicy::AllowForeign).unwrap(),
        b"foreign"
    );
    // With the opt-in but without the matching age identity, the file is simply not for us.
    assert!(matches!(
        decrypt_with(&file, &[], DecryptPolicy::AllowForeign),
        Err(Error::NoMatchingKey)
    ));
}

#[test]
fn fr9_legacy_stanza_requires_opt_in() {
    let kit = testkit("x25519");
    assert_policy(
        decrypt_with(&kit.file, &[], DecryptPolicy::EonsealOnly),
        &PolicyError::LegacyStanza,
    );
    assert_policy(
        decrypt_with(&kit.file, &[], DecryptPolicy::AllowForeign),
        &PolicyError::LegacyStanza,
    );
}

/// A real age X25519 file (C2SP test kit): this build cannot encrypt to X25519 (INTENT.md K1).
#[test]
fn fr9_legacy_decrypt_with_opt_in() {
    let kit = testkit("x25519");
    let foreign = [ForeignIdentity::parse(&kit.identity).unwrap()];
    let plaintext = decrypt_with(&kit.file, &foreign, DecryptPolicy::AllowLegacy).unwrap();
    assert_eq!(sha256_hex(&plaintext), kit.payload_sha256);
}

/// A file with both an X25519 and an age post-quantum stanza needs both opt-ins.
#[test]
fn fr9_mixed_age_file_needs_both_opt_ins() {
    let kit = testkit("hybrid_and_x25519");
    let foreign = [ForeignIdentity::parse(&kit.identity).unwrap()];
    assert_policy(
        decrypt_with(&kit.file, &foreign, DecryptPolicy::AllowForeign),
        &PolicyError::LegacyStanza,
    );
    assert_policy(
        decrypt_with(&kit.file, &foreign, DecryptPolicy::AllowLegacy),
        &PolicyError::ForeignStanza,
    );
    let plaintext = decrypt_with(&kit.file, &foreign, DecryptPolicy::AllowBoth).unwrap();
    assert_eq!(sha256_hex(&plaintext), kit.payload_sha256);
}

#[test]
fn fr9_scrypt_file_refused() {
    let mut recipient = age::scrypt::Recipient::new(SecretString::from("a passphrase for a test"));
    recipient.set_work_factor(2);
    let file = encrypt_with_age(b"secret", &[&recipient]);
    assert_policy(
        decrypt_with(&file, &[], DecryptPolicy::AllowBoth),
        &PolicyError::ScryptStanza,
    );
}

#[test]
fn fr9_ssh_stanza_refused() {
    for tag in ["ssh-ed25519", "ssh-rsa"] {
        let file = encrypt_with_age(b"x", &[&TagRecipient { tag, count: 1 }]);
        assert_policy(
            decrypt_with(&file, &[], DecryptPolicy::AllowBoth),
            &PolicyError::SshStanza,
        );
    }
}

#[test]
fn fr9_age_identity_file_load() {
    let kit = testkit("x25519");
    let dir = scratch_dir("fr9-load");
    let path = dir.join("age-identity.txt");
    {
        use secrecy::ExposeSecret;
        fs::write(&path, format!("# test\n{}\n", kit.identity.expose_secret())).unwrap();
    }
    common::make_private(&path);
    let foreign = [ForeignIdentity::load(&path).unwrap()];
    let plaintext = decrypt_with(&kit.file, &foreign, DecryptPolicy::AllowLegacy).unwrap();
    assert_eq!(sha256_hex(&plaintext), kit.payload_sha256);
    fs::write(&path, "not an identity\n").unwrap();
    assert!(matches!(
        ForeignIdentity::load(&path),
        Err(Error::KeyFile(KeyFileError::InvalidAgeIdentity))
    ));
    fs::remove_dir_all(&dir).unwrap();
}

#[cfg(unix)]
#[test]
fn k5_age_identity_mode_0644_rejected() {
    use std::os::unix::fs::PermissionsExt;
    let kit = testkit("x25519");
    let dir = scratch_dir("fr9-mode");
    let path = dir.join("age-identity.txt");
    {
        use secrecy::ExposeSecret;
        fs::write(&path, kit.identity.expose_secret()).unwrap();
    }
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(matches!(
        ForeignIdentity::load(&path),
        Err(Error::KeyFile(KeyFileError::Permissions))
    ));
    fs::remove_dir_all(&dir).unwrap();
}
