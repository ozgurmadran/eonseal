//! Unit tests of the `eonseal-h3-v1` recipient type (INTENT.md K2; T4a, T5, T14 stanza limit).

use std::collections::{HashMap, HashSet};
use std::io;
use std::path::PathBuf;
use std::sync::OnceLock;

use age::{DecryptError, Identity as _, Recipient as _};
use age_core::format::{FileKey, Stanza};
use age_core::secrecy::ExposeSecret;

use crate::consts::{
    BODY_CT_F_END, BODY_CT_M_END, BODY_CT_X_END, FILE_KEY_LEN, PK_M_END, PK_X_END, PUBLIC_KEY_LEN,
    STANZA_BODY_LEN, WRAPPED_LEN,
};
use crate::hybrid3::{combine, unwrap, wrap};
use crate::identity::FormatViolation;
use crate::{Identity, Recipient};

pub(crate) fn testdata(rel: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata")
        .join(rel)
}

pub(crate) fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd hex length");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

pub(crate) fn identity_a() -> &'static Identity {
    static ID: OnceLock<Identity> = OnceLock::new();
    ID.get_or_init(|| Identity::generate().unwrap())
}

pub(crate) fn identity_b() -> &'static Identity {
    static ID: OnceLock<Identity> = OnceLock::new();
    ID.get_or_init(|| Identity::generate().unwrap())
}

fn file_key(byte: u8) -> FileKey {
    FileKey::new(Box::new([byte; FILE_KEY_LEN]))
}

fn wrap_one(r: &Recipient, fk: &FileKey) -> (Stanza, HashSet<String>) {
    let (mut stanzas, labels) = r.wrap_file_key(fk).unwrap();
    assert_eq!(stanzas.len(), 1);
    (stanzas.pop().unwrap(), labels)
}

pub(crate) fn is_format_error(r: &Option<Result<FileKey, DecryptError>>) -> bool {
    match r {
        Some(Err(DecryptError::Io(e))) => {
            e.kind() == io::ErrorKind::InvalidData
                && e.get_ref()
                    .is_some_and(|inner| inner.is::<FormatViolation>())
        }
        _ => false,
    }
}

fn opens_to(r: &Option<Result<FileKey, DecryptError>>, fk: &FileKey) -> bool {
    matches!(r, Some(Ok(k)) if k.expose_secret() == fk.expose_secret())
}

/// Parses testdata/t4a/vectors.txt: blocks that start with `case = N`.
fn t4a_cases() -> Vec<HashMap<String, Vec<u8>>> {
    let text = std::fs::read_to_string(testdata("t4a/vectors.txt")).unwrap();
    let mut cases: Vec<HashMap<String, Vec<u8>>> = Vec::new();
    for line in text.lines() {
        if line.starts_with('#') || line.is_empty() {
            continue;
        }
        let (k, v) = line.split_once(" = ").unwrap();
        match k {
            "case" => cases.push(HashMap::new()),
            "pattern" => {}
            _ => {
                cases.last_mut().unwrap().insert(k.to_owned(), unhex(v));
            }
        }
    }
    assert_eq!(cases.len(), 3);
    cases
}

fn arr<const N: usize>(c: &HashMap<String, Vec<u8>>, k: &str) -> Box<[u8; N]> {
    c[k].clone().into_boxed_slice().try_into().unwrap()
}

#[test]
fn k2_combiner_matches_kat() {
    for c in t4a_cases() {
        let ss = combine(
            &arr(&c, "ss_f"),
            &arr(&c, "ss_m"),
            &arr(&c, "ss_x"),
            &arr(&c, "ct_f"),
            &arr(&c, "ct_m"),
            &arr(&c, "ct_x"),
            &arr(&c, "pk_f"),
            &arr(&c, "pk_m"),
            &arr(&c, "pk_x"),
        );
        assert_eq!(ss.as_slice(), c["ss"].as_slice());
    }
}

#[test]
fn k2_wrap_matches_kat() {
    for c in t4a_cases() {
        let ss: Box<[u8; 32]> = arr(&c, "ss");
        let fk: Box<[u8; FILE_KEY_LEN]> = arr(&c, "file_key");
        let wrapped = wrap(&ss, &fk).unwrap();
        assert_eq!(wrapped.as_slice(), c["wrapped"].as_slice());
        assert_eq!(*unwrap(&ss, &wrapped).unwrap().unwrap(), *fk);
        // Every single-bit change of the wrapped key fails the tag check.
        for bit in 0..WRAPPED_LEN * 8 {
            let mut bad = wrapped;
            bad[bit / 8] ^= 1 << (bit % 8);
            assert!(unwrap(&ss, &bad).unwrap().is_none(), "bit {bit}");
        }
        // A different ss does not open it either.
        let mut other_ss = *ss;
        other_ss[0] ^= 1;
        assert!(unwrap(&other_ss, &wrapped).unwrap().is_none());
    }
}

#[test]
#[cfg_attr(
    miri,
    ignore = "reaches the aws-lc-rs FFI (key generation or encapsulation), which Miri cannot run"
)]
fn k2_stanza_has_no_arguments() {
    let (stanza, _) = wrap_one(&identity_a().to_recipient(), &file_key(7));
    assert_eq!(stanza.tag, "eonseal-h3-v1");
    assert!(stanza.args.is_empty());
}

#[test]
#[cfg_attr(
    miri,
    ignore = "reaches the aws-lc-rs FFI (key generation or encapsulation), which Miri cannot run"
)]
fn k2_stanza_body_is_23328_bytes() {
    let (stanza, _) = wrap_one(&identity_a().to_recipient(), &file_key(7));
    assert_eq!(stanza.body.len(), STANZA_BODY_LEN);
    assert_eq!(stanza.body.len(), 23_328);
}

#[test]
#[cfg_attr(
    miri,
    ignore = "reaches the aws-lc-rs FFI (key generation or encapsulation), which Miri cannot run"
)]
fn k2_labels_are_eonseal_h3() {
    let (_, labels) = wrap_one(&identity_a().to_recipient(), &file_key(7));
    assert_eq!(labels, HashSet::from(["eonseal-h3".to_owned()]));
}

#[test]
#[cfg_attr(
    miri,
    ignore = "reaches the aws-lc-rs FFI (key generation or encapsulation), which Miri cannot run"
)]
fn k2_each_stanza_uses_fresh_encapsulations() {
    let r = identity_a().to_recipient();
    let (s1, _) = wrap_one(&r, &file_key(7));
    let (s2, _) = wrap_one(&r, &file_key(7));
    for (start, end) in [
        (0, BODY_CT_X_END),
        (BODY_CT_X_END, BODY_CT_M_END),
        (BODY_CT_M_END, BODY_CT_F_END),
        (BODY_CT_F_END, STANZA_BODY_LEN),
    ] {
        assert_ne!(s1.body[start..end], s2.body[start..end]);
    }
}

#[test]
#[cfg_attr(
    miri,
    ignore = "reaches the aws-lc-rs FFI (key generation or encapsulation), which Miri cannot run"
)]
fn k2_roundtrip_unwraps_file_key() {
    let fk = file_key(0x42);
    let (stanza, _) = wrap_one(&identity_a().to_recipient(), &fk);
    assert!(opens_to(&identity_a().unwrap_stanza(&stanza), &fk));
}

#[test]
#[cfg_attr(
    miri,
    ignore = "reaches the aws-lc-rs FFI (key generation or encapsulation), which Miri cannot run"
)]
fn k2_wrong_identity_is_no_match() {
    let (stanza, _) = wrap_one(&identity_a().to_recipient(), &file_key(1));
    assert!(identity_b().unwrap_stanza(&stanza).is_none());
}

#[test]
#[cfg_attr(
    miri,
    ignore = "reaches the aws-lc-rs FFI (key generation or encapsulation), which Miri cannot run"
)]
fn k2_other_stanza_types_are_ignored() {
    for tag in [
        "X25519",
        "mlkem768x25519",
        "scrypt",
        "eonseal-h3-v2",
        "eonseal-h3",
    ] {
        let stanza = Stanza {
            tag: tag.to_owned(),
            args: vec![],
            body: vec![0; STANZA_BODY_LEN],
        };
        assert!(identity_a().unwrap_stanza(&stanza).is_none(), "{tag}");
    }
}

#[test]
#[cfg_attr(
    miri,
    ignore = "reaches the aws-lc-rs FFI (key generation or encapsulation), which Miri cannot run"
)]
fn k2_stanza_with_arguments_is_format_error() {
    let (mut stanza, _) = wrap_one(&identity_a().to_recipient(), &file_key(1));
    stanza.args.push("x".to_owned());
    assert!(is_format_error(&identity_a().unwrap_stanza(&stanza)));
}

#[test]
#[cfg_attr(
    miri,
    ignore = "reaches the aws-lc-rs FFI (key generation or encapsulation), which Miri cannot run"
)]
fn k2_wrong_body_length_is_format_error() {
    let (stanza, _) = wrap_one(&identity_a().to_recipient(), &file_key(1));
    for len in [0, 1, STANZA_BODY_LEN - 1, STANZA_BODY_LEN + 1] {
        let mut body = stanza.body.clone();
        body.resize(len, 0);
        let bad = Stanza {
            tag: stanza.tag.clone(),
            args: vec![],
            body,
        };
        assert!(
            is_format_error(&identity_a().unwrap_stanza(&bad)),
            "len {len}"
        );
    }
}

/// INTENT-11: a low-order `ct_X` is a format error, not "no match".
#[test]
#[cfg_attr(
    miri,
    ignore = "reaches the aws-lc-rs FFI (key generation or encapsulation), which Miri cannot run"
)]
fn k2_low_order_ct_x_is_format_error() {
    let (stanza, _) = wrap_one(&identity_a().to_recipient(), &file_key(1));
    let mut one = [0u8; 32];
    one[0] = 1;
    // u = 0, u = 1, and a point of order 8 (RFC 7748 / libsodium blocklist).
    let order8 = unhex("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800");
    for point in [[0u8; 32].to_vec(), one.to_vec(), order8] {
        let mut body = stanza.body.clone();
        body[..BODY_CT_X_END].copy_from_slice(&point);
        let bad = Stanza {
            tag: stanza.tag.clone(),
            args: vec![],
            body,
        };
        assert!(is_format_error(&identity_a().unwrap_stanza(&bad)));
    }
}

/// T5: a single bit flip in any stanza field never yields a file key.
#[test]
#[cfg_attr(
    miri,
    ignore = "reaches the aws-lc-rs FFI (key generation or encapsulation), which Miri cannot run"
)]
fn k2_bit_flip_in_each_field_never_decrypts() {
    let fk = file_key(0x5a);
    let (stanza, _) = wrap_one(&identity_a().to_recipient(), &fk);
    let fields = [
        ("ct_X", 0, BODY_CT_X_END),
        ("ct_M", BODY_CT_X_END, BODY_CT_M_END),
        ("ct_F", BODY_CT_M_END, BODY_CT_F_END),
        ("wrapped", BODY_CT_F_END, STANZA_BODY_LEN),
    ];
    for (name, start, end) in fields {
        let mid = (start + end) / 2;
        for (pos, bit) in [(start, 0), (start, 7), (mid, 3), (end - 1, 0), (end - 1, 7)] {
            let mut body = stanza.body.clone();
            body[pos] ^= 1 << bit;
            let bad = Stanza {
                tag: stanza.tag.clone(),
                args: vec![],
                body,
            };
            let r = identity_a().unwrap_stanza(&bad);
            assert!(
                matches!(r, None | Some(Err(_))),
                "{name} byte {pos} bit {bit} decrypted"
            );
        }
    }
}

/// T5: a single bit flip in any component of the recipient's public key never lets the identity decrypt.
/// This includes bit 255 of `pk_X`, which X25519 ignores: the combiner hashes the public key bytes.
#[test]
#[cfg_attr(
    miri,
    ignore = "reaches the aws-lc-rs FFI (key generation or encapsulation), which Miri cannot run"
)]
fn k2_bit_flip_in_each_public_key_component_never_decrypts() {
    let pk = identity_a().to_recipient().to_bytes();
    assert_eq!(pk.len(), PUBLIC_KEY_LEN);
    let fields = [
        ("pk_X", 0, PK_X_END),
        ("pk_M", PK_X_END, PK_M_END),
        ("pk_F", PK_M_END, PUBLIC_KEY_LEN),
    ];
    for (name, start, end) in fields {
        for (pos, bit) in [(start, 0), ((start + end) / 2, 3), (end - 1, 7)] {
            let mut bad = pk.clone();
            bad[pos] ^= 1 << bit;
            match Recipient::from_bytes(&bad) {
                // Rejected when parsed: also acceptable.
                Err(_) => {}
                Ok(r) => {
                    let fk = file_key(9);
                    let (stanza, _) = wrap_one(&r, &fk);
                    let res = identity_a().unwrap_stanza(&stanza);
                    assert!(
                        matches!(res, None | Some(Err(_))),
                        "{name} byte {pos} bit {bit} decrypted"
                    );
                }
            }
        }
    }
}

/// T14: more than 256 stanzas is a format error before any decapsulation. The 257 stanzas are all valid for
/// this identity, so any decapsulation would have succeeded.
#[test]
#[cfg_attr(
    miri,
    ignore = "reaches the aws-lc-rs FFI (key generation or encapsulation), which Miri cannot run"
)]
fn k2_more_than_256_stanzas_is_format_error() {
    let fk = file_key(3);
    let (stanza, _) = wrap_one(&identity_a().to_recipient(), &fk);
    let stanzas_257: Vec<Stanza> = (0..257)
        .map(|_| Stanza {
            tag: stanza.tag.clone(),
            args: vec![],
            body: stanza.body.clone(),
        })
        .collect();
    assert!(is_format_error(&identity_a().unwrap_stanzas(&stanzas_257)));
    assert!(opens_to(
        &identity_a().unwrap_stanzas(&stanzas_257[..256]),
        &fk
    ));
}
