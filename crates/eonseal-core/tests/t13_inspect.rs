//! T13 / K6: `inspect` reports the format version and the known recipient types, for binary and armored files,
//! without an identity (INTENT.md K6, PLAN.md §5.8).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::collections::BTreeSet;
use std::fs;
use std::io::Write;

use common::{TagRecipient, encrypt, encrypt_with_age, identity, pattern, testdata};
use eonseal_core::consts::{AGE_FORMAT, KNOWN_TAGS, STANZA_TAG};
use eonseal_core::{Error, OutputFormat, SecretString, encrypt_stream_as, inspect};

fn tags_of(file: &[u8]) -> Vec<&'static str> {
    let report = inspect(file).unwrap();
    assert_eq!(report.format, AGE_FORMAT);
    report.tags
}

/// The age file inside a C2SP test kit vector (testdata/SOURCES.md): it follows the first blank line.
fn testkit_file(name: &str) -> Vec<u8> {
    let raw = fs::read(testdata(&format!("foreign/{name}"))).unwrap();
    let split = raw.windows(2).position(|w| w == b"\n\n").unwrap();
    raw[split + 2..].to_vec()
}

#[test]
fn k6_inspect_reports_eonseal_tag() {
    let file = encrypt(&pattern(100), &[identity().to_recipient()]);
    assert_eq!(tags_of(&file), [STANZA_TAG]);
}

#[test]
fn k6_inspect_reports_each_known_tag() {
    let mut seen = BTreeSet::new();
    let mut check = |file: &[u8], want: &[&'static str]| {
        let tags = tags_of(file);
        assert_eq!(tags, want);
        seen.extend(tags);
    };

    check(&encrypt(b"x", &[identity().to_recipient()]), &[STANZA_TAG]);

    // Real age recipients: post-quantum hybrid and passphrase (low work factor, test only).
    let pq = age::pq::Identity::generate().to_public();
    check(&encrypt_with_age(b"x", &[&pq]), &["mlkem768x25519"]);
    let mut scrypt = age::scrypt::Recipient::new(SecretString::from("a passphrase for a test"));
    scrypt.set_work_factor(2);
    check(&encrypt_with_age(b"x", &[&scrypt]), &["scrypt"]);

    // A real age X25519 file and a mixed one from the C2SP test kit.
    check(&testkit_file("x25519"), &["X25519"]);
    check(
        &testkit_file("hybrid_and_x25519"),
        &["mlkem768x25519", "X25519"],
    );

    // Types this build cannot encrypt to, written by a test-only recipient.
    for tag in ["X25519", "ssh-ed25519", "ssh-rsa", "mlkem768p256tagv2"] {
        check(
            &encrypt_with_age(b"x", &[&TagRecipient { tag, count: 1 }]),
            &[tag],
        );
    }

    let known: BTreeSet<_> = KNOWN_TAGS.iter().copied().collect();
    assert_eq!(seen, known, "every known tag is covered");
}

#[test]
fn k6_inspect_does_not_report_unknown_tags() {
    let file = encrypt_with_age(
        b"x",
        &[&TagRecipient {
            tag: "example.com/unknown",
            count: 3,
        }],
    );
    assert!(tags_of(&file).is_empty());
}

#[test]
fn t13_inspect_binary_and_armored() {
    let rs = [identity().to_recipient()];
    for format in [OutputFormat::Binary, OutputFormat::Armored] {
        let mut w = encrypt_stream_as(Vec::new(), &rs, format).unwrap();
        w.write_all(&pattern(70_000)).unwrap();
        let file = w.finish().unwrap();
        assert_eq!(tags_of(&file), [STANZA_TAG], "{format:?}");
    }
}

#[test]
fn k6_inspect_rejects_a_non_age_file() {
    for file in [
        &b"not an age file\n"[..],
        b"",
        b"age-encryption.org/v1\n-> X25519\n",
    ] {
        match inspect(file) {
            Err(Error::Corrupted(_)) => {}
            other => panic!("expected a format error, got {other:?}"),
        }
    }
}
