//! T6 and K7: tampering and truncation are detected, and decryption to a file never leaves output behind
//! (INTENT.md T6, K7).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::fs;
use std::io::{self, Read};
use std::path::Path;
use std::sync::OnceLock;

use common::{identity, leftovers, other_identity, pattern, scratch_dir};
use eonseal_core::{
    DecryptOptions, Error, OutputFormat, Overwrite, decrypt_to_file, encrypt_to_file,
};

/// Plaintext of three STREAM chunks: 64 KiB, 64 KiB and 18,928 bytes.
const PLAINTEXT_LEN: usize = 150_000;
const CHUNK: usize = 64 * 1024 + 16;

struct Sample {
    file: Vec<u8>,
    /// Offset of the `---` line (the MAC line).
    mac_line: usize,
    /// Offset of the 16-byte payload nonce.
    nonce: usize,
    /// Offset of the first payload chunk.
    payload: usize,
}

fn sample() -> &'static Sample {
    static SAMPLE: OnceLock<Sample> = OnceLock::new();
    SAMPLE.get_or_init(|| {
        let file = common::encrypt(&pattern(PLAINTEXT_LEN), &[identity().to_recipient()]);
        let mac_line = find(&file, b"\n--- ") + 1;
        let nonce = mac_line + find(&file[mac_line..], b"\n") + 1;
        let payload = nonce + 16;
        assert_eq!(
            file.len() - payload,
            2 * CHUNK + (PLAINTEXT_LEN - 2 * 65_536) + 16
        );
        Sample {
            file,
            mac_line,
            nonce,
            payload,
        }
    })
}

fn find(haystack: &[u8], needle: &[u8]) -> usize {
    haystack
        .windows(needle.len())
        .position(|w| w == needle)
        .unwrap()
}

/// Decrypts `bytes` into a fresh directory. Asserts that the result is an error and that neither the output
/// nor a temporary file exists afterwards. Returns the error.
fn decrypt_must_fail(name: &str, bytes: &[u8]) -> Error {
    let dir = scratch_dir(name);
    let out = dir.join("out.bin");
    let err = decrypt_to_file(
        bytes,
        &out,
        std::slice::from_ref(identity()),
        &DecryptOptions::default(),
        Overwrite::Refuse,
    )
    .expect_err("tampered file decrypted");
    assert!(!out.exists(), "{name}: output exists");
    assert!(leftovers(&dir).is_empty(), "{name}: temporary file left");
    fs::remove_dir_all(&dir).unwrap();
    err
}

fn flipped(at: usize) -> Vec<u8> {
    let mut bytes = sample().file.clone();
    bytes[at] ^= 0x01;
    bytes
}

fn assert_corrupted(e: &Error, what: &str) {
    assert!(matches!(e, Error::Corrupted(_)), "{what}: {e:?}");
}

#[test]
fn t6_untampered_sample_decrypts() {
    let dir = scratch_dir("t6-ok");
    let out = dir.join("out.bin");
    decrypt_to_file(
        &sample().file[..],
        &out,
        std::slice::from_ref(identity()),
        &DecryptOptions::default(),
        Overwrite::Refuse,
    )
    .unwrap();
    assert_eq!(fs::read(&out).unwrap(), pattern(PLAINTEXT_LEN));
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn t6_tamper_header() {
    let s = sample();
    let stanza_line = find(&s.file, b"\n-> eonseal-h3-v1") + 1;
    let cases = [
        ("version line", 3),
        ("stanza tag", stanza_line + 5),
        ("stanza body", stanza_line + 2000),
        ("MAC line marker", s.mac_line),
    ];
    for (what, at) in cases {
        // A changed tag or body makes the stanza unreadable for this identity ("no matching key"); everything
        // else is a format or MAC error. Either way nothing is written.
        let e = decrypt_must_fail("t6-header", &flipped(at));
        assert!(
            matches!(e, Error::Corrupted(_) | Error::NoMatchingKey),
            "{what}: {e:?}"
        );
    }
}

#[test]
fn t6_tamper_mac() {
    let s = sample();
    let mut bytes = s.file.clone();
    // Replace one base64 character of the MAC with another valid one.
    let at = s.mac_line + 10;
    bytes[at] = if bytes[at] == b'A' { b'B' } else { b'A' };
    assert_corrupted(&decrypt_must_fail("t6-mac", &bytes), "MAC");
}

#[test]
fn t6_tamper_nonce() {
    let s = sample();
    for at in [s.nonce, s.nonce + 15] {
        assert_corrupted(&decrypt_must_fail("t6-nonce", &flipped(at)), "nonce");
    }
}

#[test]
fn t6_tamper_chunk_first_last_byte() {
    let s = sample();
    let len = s.file.len();
    let starts = [s.payload, s.payload + CHUNK, s.payload + 2 * CHUNK];
    for (i, start) in starts.iter().enumerate() {
        let end = if i == 2 { len } else { start + CHUNK };
        for at in [*start, end - 1] {
            assert_corrupted(
                &decrypt_must_fail("t6-chunk", &flipped(at)),
                &format!("chunk {i} byte {at}"),
            );
        }
    }
}

#[test]
fn t6_truncate_at_chunk_boundary() {
    let s = sample();
    for cut in [s.payload, s.payload + CHUNK, s.payload + 2 * CHUNK] {
        assert_corrupted(
            &decrypt_must_fail("t6-trunc-boundary", &s.file[..cut]),
            &format!("cut at {cut}"),
        );
    }
}

#[test]
fn t6_truncate_mid_chunk() {
    let s = sample();
    let len = s.file.len();
    for cut in [
        s.payload + 100,
        s.payload + CHUNK + 1000,
        len - 1,
        s.nonce + 8,
    ] {
        assert_corrupted(
            &decrypt_must_fail("t6-trunc-mid", &s.file[..cut]),
            &format!("cut at {cut}"),
        );
    }
}

#[test]
fn k7_truncated_file_leaves_no_output() {
    let s = sample();
    decrypt_must_fail("k7-trunc", &s.file[..s.file.len() - 1]);
}

#[test]
fn k7_tampered_chunk_leaves_no_output() {
    let s = sample();
    decrypt_must_fail("k7-tamper", &flipped(s.payload + CHUNK + 5));
}

/// The distinction users see (INTENT.md K7): a file for another key versus a damaged file.
#[test]
fn k7_no_match_and_corrupted_are_distinct() {
    let s = sample();
    let dir = scratch_dir("k7-distinct");
    let out = dir.join("out.bin");
    let no_match = decrypt_to_file(
        &s.file[..],
        &out,
        std::slice::from_ref(other_identity()),
        &DecryptOptions::default(),
        Overwrite::Refuse,
    )
    .unwrap_err();
    assert!(matches!(no_match, Error::NoMatchingKey), "{no_match:?}");
    assert!(!out.exists());
    let corrupted = decrypt_must_fail("k7-distinct-2", &s.file[..s.file.len() - 1]);
    assert_ne!(no_match.to_string(), corrupted.to_string());
    fs::remove_dir_all(&dir).unwrap();
}

/// A reader that fails after some bytes, like a disk error halfway through.
struct FailingReader {
    left: usize,
}

impl Read for FailingReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.left == 0 {
            return Err(io::Error::other("simulated read failure"));
        }
        let n = self.left.min(buf.len());
        buf[..n].fill(0x55);
        self.left -= n;
        Ok(n)
    }
}

#[test]
fn k7_encrypt_output_atomic() {
    let dir = scratch_dir("k7-encrypt");
    let out = dir.join("out.age");
    let err = encrypt_to_file(
        FailingReader { left: 100_000 },
        &out,
        &[identity().to_recipient()],
        OutputFormat::Binary,
        Overwrite::Refuse,
    )
    .unwrap_err();
    assert!(matches!(err, Error::Io(_)), "{err:?}");
    assert!(!out.exists());
    assert!(leftovers(&dir).is_empty());
    // An existing output is kept unless replacing is allowed.
    fs::write(&out, b"old").unwrap();
    let err = encrypt_to_file(
        &b"new"[..],
        &out,
        &[identity().to_recipient()],
        OutputFormat::Binary,
        Overwrite::Refuse,
    )
    .unwrap_err();
    assert!(matches!(err, Error::Io(ref e) if e.kind() == io::ErrorKind::AlreadyExists));
    assert_eq!(fs::read(&out).unwrap(), b"old");
    check_dir_clean(&dir);
}

fn check_dir_clean(dir: &Path) {
    assert!(leftovers(dir).is_empty());
    fs::remove_dir_all(dir).unwrap();
}
