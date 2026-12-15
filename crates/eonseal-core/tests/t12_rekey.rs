//! T12 / K6: `rekey` re-encrypts a file in place to new recipients, keeps its form, and leaves the original
//! untouched on any error (INTENT.md K6 and K7, PLAN.md §5.8).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use common::{decrypt, identity, leftovers, other_identity, pattern, scratch_dir, testdata};
use eonseal_core::consts::{ARMOR_BEGIN, STANZA_TAG};
use eonseal_core::{
    DecryptOptions, DecryptPolicy, Error, ForeignIdentity, OutputFormat, PolicyError, Recipient,
    SecretString, encrypt_stream_as, inspect, rekey_file, rekey_file_with,
};

const LEN: usize = 200_000;

fn write_sample(dir: &Path, name: &str, format: OutputFormat) -> PathBuf {
    let mut w = encrypt_stream_as(Vec::new(), &[identity().to_recipient()], format).unwrap();
    w.write_all(&pattern(LEN)).unwrap();
    let path = dir.join(name);
    fs::write(&path, w.finish().unwrap()).unwrap();
    path
}

fn assert_unchanged(path: &Path, before: &[u8], dir: &Path) {
    assert_eq!(fs::read(path).unwrap(), before, "the original is unchanged");
    assert!(leftovers(dir).is_empty(), "no temporary file is left");
}

#[test]
fn t12_rekey_success_switches_recipients() {
    let dir = scratch_dir("t12-switch");
    let path = write_sample(&dir, "a.age", OutputFormat::Binary);
    let before = fs::read(&path).unwrap();

    rekey_file(
        &path,
        std::slice::from_ref(identity()),
        &[other_identity().to_recipient()],
    )
    .unwrap();

    let after = fs::read(&path).unwrap();
    assert_ne!(after, before);
    assert_eq!(
        decrypt(&after, std::slice::from_ref(other_identity())).unwrap(),
        pattern(LEN)
    );
    assert!(matches!(
        decrypt(&after, std::slice::from_ref(identity())),
        Err(Error::NoMatchingKey)
    ));
    assert!(leftovers(&dir).is_empty());
}

#[test]
fn k6_rekey_replaces_recipients() {
    let dir = scratch_dir("k6-rekey");
    let path = write_sample(&dir, "a.age", OutputFormat::Binary);
    let both = [identity().to_recipient(), other_identity().to_recipient()];
    rekey_file(&path, std::slice::from_ref(identity()), &both).unwrap();

    let after = fs::read(&path).unwrap();
    assert_eq!(inspect(&after[..]).unwrap().tags, [STANZA_TAG]);
    for id in [identity(), other_identity()] {
        assert_eq!(
            decrypt(&after, std::slice::from_ref(id)).unwrap(),
            pattern(LEN)
        );
    }
}

#[test]
fn t12_rekey_keeps_the_form() {
    let dir = scratch_dir("t12-form");
    let rs = [identity().to_recipient()];
    for (name, format) in [
        ("binary.age", OutputFormat::Binary),
        ("armored.age", OutputFormat::Armored),
    ] {
        let path = write_sample(&dir, name, format);
        rekey_file(&path, std::slice::from_ref(identity()), &rs).unwrap();
        let after = fs::read(&path).unwrap();
        let armored = after.starts_with(ARMOR_BEGIN.as_bytes());
        assert_eq!(armored, format == OutputFormat::Armored, "{name}");
        assert_eq!(
            decrypt(&after, std::slice::from_ref(identity())).unwrap(),
            pattern(LEN)
        );
    }
}

#[test]
fn t12_rekey_failure_leaves_original() {
    let dir = scratch_dir("t12-fail");
    let rs = [other_identity().to_recipient()];

    // No matching key.
    let path = write_sample(&dir, "nokey.age", OutputFormat::Binary);
    let before = fs::read(&path).unwrap();
    let r = rekey_file(&path, std::slice::from_ref(other_identity()), &rs);
    assert!(matches!(r, Err(Error::NoMatchingKey)), "{r:?}");
    assert_unchanged(&path, &before, &dir);

    // A tampered last chunk: the earlier chunks were already re-encrypted when the error is found.
    let path = write_sample(&dir, "tampered.age", OutputFormat::Binary);
    let mut tampered = fs::read(&path).unwrap();
    let last = tampered.len() - 1;
    tampered[last] ^= 1;
    fs::write(&path, &tampered).unwrap();
    let r = rekey_file(&path, std::slice::from_ref(identity()), &rs);
    assert!(matches!(r, Err(Error::Corrupted(_))), "{r:?}");
    assert_unchanged(&path, &tampered, &dir);

    // A truncated file.
    let path = write_sample(&dir, "truncated.age", OutputFormat::Binary);
    let mut truncated = fs::read(&path).unwrap();
    truncated.truncate(truncated.len() - 100);
    fs::write(&path, &truncated).unwrap();
    let r = rekey_file(&path, std::slice::from_ref(identity()), &rs);
    assert!(matches!(r, Err(Error::Corrupted(_))), "{r:?}");
    assert_unchanged(&path, &truncated, &dir);

    // No recipients, and too many.
    let path = write_sample(&dir, "recipients.age", OutputFormat::Binary);
    let before = fs::read(&path).unwrap();
    let r = rekey_file(&path, std::slice::from_ref(identity()), &[]);
    assert!(
        matches!(r, Err(Error::Policy(PolicyError::NoRecipients))),
        "{r:?}"
    );
    let many: Vec<Recipient> = vec![identity().to_recipient(); 256];
    let r = rekey_file(&path, std::slice::from_ref(identity()), &many);
    assert!(
        matches!(r, Err(Error::Policy(PolicyError::TooManyRecipients))),
        "{r:?}"
    );
    assert_unchanged(&path, &before, &dir);

    // A file that does not exist.
    let r = rekey_file(
        &dir.join("missing.age"),
        std::slice::from_ref(identity()),
        &rs,
    );
    assert!(matches!(r, Err(Error::Io(_))), "{r:?}");
}

#[test]
fn t12_rekey_legacy_file_needs_opt_in() {
    // A real age X25519 file from the C2SP test kit (testdata/SOURCES.md): headers, a blank line, the file.
    let raw = fs::read(testdata("foreign/x25519")).unwrap();
    let split = raw.windows(2).position(|w| w == b"\n\n").unwrap();
    let head = std::str::from_utf8(&raw[..split]).unwrap();
    let key = head
        .lines()
        .find_map(|l| l.strip_prefix("identity: "))
        .unwrap();
    let foreign = [ForeignIdentity::parse(&SecretString::from(key.to_owned())).unwrap()];

    let dir = scratch_dir("t12-legacy");
    let path = dir.join("legacy.age");
    let original = raw[split + 2..].to_vec();
    fs::write(&path, &original).unwrap();
    let rs = [identity().to_recipient()];

    let refused = DecryptOptions {
        foreign: &foreign,
        policy: DecryptPolicy::EonsealOnly,
    };
    let r = rekey_file_with(&path, &[], &rs, &refused);
    assert!(
        matches!(r, Err(Error::Policy(PolicyError::LegacyStanza))),
        "{r:?}"
    );
    assert_unchanged(&path, &original, &dir);

    let allowed = DecryptOptions {
        foreign: &foreign,
        policy: DecryptPolicy::AllowLegacy,
    };
    rekey_file_with(&path, &[], &rs, &allowed).unwrap();
    let after = fs::read(&path).unwrap();
    assert_eq!(inspect(&after[..]).unwrap().tags, [STANZA_TAG]);
    assert!(decrypt(&after, std::slice::from_ref(identity())).is_ok());
    assert!(leftovers(&dir).is_empty());
}

/// T12, interrupted write: the output is complete but the final replace fails. The original stays and no
/// temporary file is left.
#[test]
fn t12_rekey_failed_replace_leaves_original() {
    let dir = scratch_dir("t12-replace");
    let path = write_sample(&dir, "a.age", OutputFormat::Binary);
    let before = fs::read(&path).unwrap();
    if !block_replace(&dir, &path) {
        eprintln!("skipped: this user can replace files in a read-only directory (root?)");
        return;
    }
    let r = rekey_file(
        &path,
        std::slice::from_ref(identity()),
        &[other_identity().to_recipient()],
    );
    unblock_replace(&dir, &path);
    assert!(matches!(r, Err(Error::Io(_))), "{r:?}");
    assert_unchanged(&path, &before, &dir);
}

/// Windows cannot replace a read-only file.
#[cfg(windows)]
fn block_replace(_dir: &Path, file: &Path) -> bool {
    let mut perms = fs::metadata(file).unwrap().permissions();
    perms.set_readonly(true);
    fs::set_permissions(file, perms).unwrap();
    true
}

#[cfg(windows)]
fn unblock_replace(_dir: &Path, file: &Path) {
    let mut perms = fs::metadata(file).unwrap().permissions();
    #[allow(clippy::permissions_set_readonly_false)]
    perms.set_readonly(false);
    fs::set_permissions(file, perms).unwrap();
}

/// On Unix the rename is blocked by a read-only directory (root ignores this; the test is then skipped).
#[cfg(unix)]
fn block_replace(dir: &Path, _file: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o500)).unwrap();
    let probe = dir.join("probe");
    if fs::write(&probe, b"").is_ok() {
        let _ = fs::remove_file(&probe);
        unblock_replace(dir, _file);
        return false;
    }
    true
}

#[cfg(unix)]
fn unblock_replace(dir: &Path, _file: &Path) {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).unwrap();
}
