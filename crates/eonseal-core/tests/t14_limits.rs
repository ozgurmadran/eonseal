//! T14: resource limits (INTENT.md K2 v0.7).
//!
//! age 0.13 parses headers in time that grows with the square of their size (M-0011), so these files are built
//! from tiny stanzas or a few long lines, never from many 64-column stanza bodies.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::{TagRecipient, decrypt, encrypt_with_age, identity};
use eonseal_core::{Error, PolicyError, Recipient};

fn assert_corrupted_with(e: &Error, detail: &str) {
    match e {
        Error::Corrupted(d) => assert_eq!(d.as_str(), detail),
        other => panic!("expected Corrupted({detail}), got {other:?}"),
    }
}

/// age adds one grease stanza, so 256 tiny stanzas become 257 in the file.
#[test]
fn k2_more_than_256_stanzas_in_file_is_format_error() {
    let file = encrypt_with_age(
        b"x",
        &[&TagRecipient {
            tag: "x-test",
            count: 256,
        }],
    );
    let e = decrypt(&file, std::slice::from_ref(identity())).unwrap_err();
    assert_corrupted_with(&e, "more than 256 stanzas");
}

/// 255 tiny stanzas plus age's grease stanza make exactly 256: within the limit, so the result is "no match".
#[test]
fn k2_256_stanzas_in_file_are_accepted() {
    let file = encrypt_with_age(
        b"x",
        &[&TagRecipient {
            tag: "x-test",
            count: 255,
        }],
    );
    let e = decrypt(&file, std::slice::from_ref(identity())).unwrap_err();
    assert!(matches!(e, Error::NoMatchingKey), "{e:?}");
}

/// A header line that never ends: the read fails at 9 MiB instead of buffering it all.
#[test]
fn k2_header_over_9_mib_is_format_error() {
    let mut file = b"age-encryption.org/v1\n-> ".to_vec();
    file.resize(file.len() + 10 * 1024 * 1024, b'a');
    let e = decrypt(&file, std::slice::from_ref(identity())).unwrap_err();
    assert_corrupted_with(&e, "the header is larger than 9 MiB");
}

/// A valid header of about 8 MiB (one very long stanza tag) passes the limit; the file is simply not for us.
#[test]
fn k2_header_under_9_mib_is_read() {
    let mut file = b"age-encryption.org/v1\n-> ".to_vec();
    file.resize(file.len() + 8 * 1024 * 1024, b'a');
    file.extend_from_slice(b"\n\n--- ");
    file.extend_from_slice(b"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n");
    file.extend_from_slice(&[0u8; 16 + 32]);
    let e = decrypt(&file, std::slice::from_ref(identity())).unwrap_err();
    assert!(matches!(e, Error::NoMatchingKey), "{e:?}");
}

#[test]
fn k2_more_than_255_recipients_refused() {
    let r = identity().to_recipient();
    let rs: Vec<Recipient> = vec![r; 256];
    match eonseal_core::encrypt_stream(Vec::new(), &rs) {
        Err(Error::Policy(PolicyError::TooManyRecipients)) => {}
        Err(e) => panic!("unexpected error: {e:?}"),
        Ok(_) => panic!("256 recipients accepted"),
    }
    match eonseal_core::encrypt_stream(Vec::new(), &[]) {
        Err(Error::Policy(PolicyError::NoRecipients)) => {}
        Err(e) => panic!("unexpected error: {e:?}"),
        Ok(_) => panic!("no recipients accepted"),
    }
}

/// 255 recipients are allowed and give exactly 256 stanzas. Encryption only: parsing such a header takes about
/// an hour with age 0.13 (INTENT.md Appendix A).
#[test]
#[ignore = "about 255 encapsulations; run by hand"]
fn k2_255_recipients_make_256_stanzas() {
    let r = identity().to_recipient();
    let rs: Vec<Recipient> = vec![r; 255];
    let file = common::encrypt(b"x", &rs);
    let stanzas = file
        .split(|b| *b == b'\n')
        .filter(|line| line.starts_with(b"-> "))
        .count();
    assert_eq!(stanzas, 256);
}
