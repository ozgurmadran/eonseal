//! Entry points for the cargo-fuzz targets in `fuzz/` (PLAN.md §3.5, P5). Compiled only with the `fuzzing`
//! feature, which release builds never enable.
//!
//! Each function feeds untrusted bytes to one parser and discards the result. The fuzzer looks for panics,
//! hangs and excessive memory use; every input must give either a value or an error.

use std::sync::OnceLock;

use age::Identity as _;
use age_core::format::Stanza;
use zeroize::Zeroizing;

use crate::consts::{FILE_KEY_LEN, STANZA_BODY_LEN, STANZA_TAG};
use crate::hybrid3;
use crate::identity::Identity;
use crate::keyfile;
use crate::recipient::Recipient;

/// The public key armor parser (D-3), including the length check and the trial ML-KEM encapsulation.
pub fn parse_public_key_armor(data: &[u8]) {
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = Recipient::parse_armored(text);
    }
}

/// The identity plaintext decoder (D-1) and, for well-formed input, the K5 load checks.
pub fn parse_identity_plaintext(data: &[u8]) {
    if let Ok(plaintext) = keyfile::decode(data) {
        let _ = Identity::from_plaintext(plaintext);
    }
}

/// A fixed identity and one valid stanza body for it, made once per fuzzing process.
fn target() -> Option<&'static (Identity, Vec<u8>)> {
    static TARGET: OnceLock<Option<(Identity, Vec<u8>)>> = OnceLock::new();
    TARGET
        .get_or_init(|| {
            let identity = Identity::generate().ok()?;
            let file_key = Zeroizing::new([0x42; FILE_KEY_LEN]);
            let body = hybrid3::encapsulate(identity.to_recipient().parts(), &file_key).ok()?;
            Some((identity, body))
        })
        .as_ref()
}

/// K2 decapsulation of one `eonseal-h3-v1` stanza against a fixed identity. The first input byte selects the
/// mode:
/// - even: the rest of the input is the whole stanza body (mostly length errors);
/// - odd, bit 1 clear: a valid body whose bytes, starting at the offset in the next two input bytes, are
///   replaced by the rest of the input (reaches X25519, ML-KEM, FrodoKEM and the AEAD);
/// - odd, bit 1 set: as before, and the stanza also carries an argument (always a format error).
pub fn unwrap_stanza_body(data: &[u8]) {
    let Some((identity, valid)) = target() else {
        return;
    };
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    let mut args = Vec::new();
    let body = if mode & 1 == 0 {
        rest.to_vec()
    } else {
        if mode & 2 != 0 {
            args.push("x".to_owned());
        }
        let (offset, patch) = match rest {
            [hi, lo, patch @ ..] => (usize::from(u16::from_be_bytes([*hi, *lo])), patch),
            _ => (0, rest),
        };
        let offset = offset.checked_rem(STANZA_BODY_LEN).unwrap_or(0);
        let mut body = valid.clone();
        if let Some(window) = body.get_mut(offset..) {
            for (b, p) in window.iter_mut().zip(patch) {
                *b = *p;
            }
        }
        body
    };
    let stanza = Stanza {
        tag: STANZA_TAG.to_owned(),
        args,
        body,
    };
    let _ = identity.unwrap_stanza(&stanza);
}
