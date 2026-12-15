//! Unit tests of the key formats and identity load checks (INTENT.md K5, INTENT-10, §7.1 item 3; T8).

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::Value;
use sha3::{Digest, Sha3_256};

use crate::consts::{
    FRODO_SK_LEN, MLKEM_DK_EK_END, MLKEM_DK_EK_START, MLKEM_DK_HEK_END, MLKEM_DK_LEN, PK_M_END,
    PK_X_END,
};
use crate::error::{Error, KeyFileError};
use crate::identity::mlkem_dk_hash_ok;
use crate::k2_tests::{identity_a, identity_b, testdata, unhex};
use crate::keyfile::IdentityPlaintext;
use crate::secret::SecretBytes;
use crate::{Identity, Recipient};

fn invalid_pk(r: Result<Recipient, Error>) -> &'static str {
    match r {
        Err(Error::KeyFile(KeyFileError::InvalidPublicKey(reason))) => reason,
        Err(e) => panic!("unexpected error {e:?}"),
        Ok(_) => panic!("accepted"),
    }
}

/// Builds armor around arbitrary bytes with a correct fingerprint header.
fn armor_bytes(bytes: &[u8]) -> String {
    let mut out = String::from("-----BEGIN EONSEAL PUBLIC KEY-----\nVersion: 1\nFingerprint: ");
    out.push_str(&fingerprint_of(bytes));
    out.push('\n');
    let encoded = STANDARD.encode(bytes);
    for line in encoded.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(line).unwrap());
        out.push('\n');
    }
    out.push_str("-----END EONSEAL PUBLIC KEY-----\n");
    out
}

fn fingerprint_of(bytes: &[u8]) -> String {
    use sha2::Sha256;
    let d = Sha256::new()
        .chain_update(b"eonseal.v1/fpr")
        .chain_update(bytes)
        .finalize();
    d[..16]
        .chunks(2)
        .map(|c| format!("{:02x}{:02x}", c[0], c[1]))
        .collect::<Vec<_>>()
        .join(" ")
}

// ---------------------------------------------------------------------------------------------------------------
// Public key armor (D-3).
// ---------------------------------------------------------------------------------------------------------------

#[test]
#[cfg_attr(
    miri,
    ignore = "reaches the aws-lc-rs FFI (key generation or encapsulation), which Miri cannot run"
)]
fn k5_pubkey_armor_roundtrip() {
    let r = identity_a().to_recipient();
    let armored = r.to_armored();
    let lines: Vec<&str> = armored.split('\n').collect();
    assert_eq!(lines[0], "-----BEGIN EONSEAL PUBLIC KEY-----");
    assert_eq!(lines[1], "Version: 1");
    assert_eq!(lines[2], format!("Fingerprint: {}", r.fingerprint()));
    assert_eq!(lines[lines.len() - 2], "-----END EONSEAL PUBLIC KEY-----");
    assert_eq!(lines[lines.len() - 1], "", "ends with LF");
    let body = &lines[3..lines.len() - 2];
    assert!(body[..body.len() - 1].iter().all(|l| l.len() == 64));
    assert!(!armored.contains('\r'));

    let parsed = Recipient::parse_armored(&armored).unwrap();
    assert_eq!(parsed.to_bytes(), r.to_bytes());
    assert_eq!(parsed.fingerprint(), r.fingerprint());
    // The armor helper of this test produces the same text.
    assert_eq!(armor_bytes(&r.to_bytes()), armored);
}

#[test]
#[cfg_attr(
    miri,
    ignore = "reaches the aws-lc-rs FFI (key generation or encapsulation), which Miri cannot run"
)]
fn k5_pubkey_fingerprint_format() {
    let fpr = identity_a().to_recipient().fingerprint();
    let groups: Vec<&str> = fpr.split(' ').collect();
    assert_eq!(groups.len(), 8);
    assert!(groups.iter().all(|g| {
        g.len() == 4
            && g.chars()
                .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c))
    }));
    assert_eq!(fpr, fingerprint_of(&identity_a().to_recipient().to_bytes()));
    assert_ne!(fpr, identity_b().to_recipient().fingerprint());
}

#[test]
#[cfg_attr(
    miri,
    ignore = "reaches the aws-lc-rs FFI (key generation or encapsulation), which Miri cannot run"
)]
fn k5_pubkey_crlf_and_missing_final_newline_accepted() {
    let armored = identity_a().to_recipient().to_armored();
    let crlf = armored.replace('\n', "\r\n");
    Recipient::parse_armored(&crlf).unwrap();
    Recipient::parse_armored(armored.trim_end_matches('\n')).unwrap();
}

#[test]
#[cfg_attr(
    miri,
    ignore = "reaches the aws-lc-rs FFI (key generation or encapsulation), which Miri cannot run"
)]
fn k5_pubkey_bad_armor_rejected() {
    let good = identity_a().to_recipient().to_armored();
    let lines: Vec<&str> = good.lines().collect();
    let join = |ls: &[&str]| ls.join("\n") + "\n";

    // Missing BEGIN line.
    invalid_pk(Recipient::parse_armored(&join(&lines[1..])));
    // Wrong BEGIN marker.
    invalid_pk(Recipient::parse_armored(
        &good.replace("BEGIN EONSEAL PUBLIC KEY", "BEGIN AGE PUBLIC KEY"),
    ));
    // Unsupported version.
    invalid_pk(Recipient::parse_armored(
        &good.replace("Version: 1", "Version: 2"),
    ));
    // Headers in the wrong order.
    let mut swapped = lines.clone();
    swapped.swap(1, 2);
    invalid_pk(Recipient::parse_armored(&join(&swapped)));
    // A blank line between the headers and the base64.
    let mut blank = lines.clone();
    blank.insert(3, "");
    invalid_pk(Recipient::parse_armored(&join(&blank)));
    // Missing END line.
    invalid_pk(Recipient::parse_armored(&join(&lines[..lines.len() - 1])));
    // Data after the END line.
    invalid_pk(Recipient::parse_armored(&(good.clone() + "garbage\n")));
    // Base64 wrapped at 76 columns.
    let b64: String = lines[3..lines.len() - 1].concat();
    let mut rewrapped: Vec<String> = lines[..3].iter().map(|s| s.to_string()).collect();
    rewrapped.extend(
        b64.as_bytes()
            .chunks(76)
            .map(|c| String::from_utf8(c.to_vec()).unwrap()),
    );
    rewrapped.push(lines[lines.len() - 1].to_string());
    invalid_pk(Recipient::parse_armored(&(rewrapped.join("\n") + "\n")));
    // An invalid base64 character.
    let mut bad_char: Vec<String> = lines.iter().map(|s| s.to_string()).collect();
    bad_char[5].replace_range(0..1, "*");
    invalid_pk(Recipient::parse_armored(&(bad_char.join("\n") + "\n")));
    // Empty input.
    invalid_pk(Recipient::parse_armored(""));
}

#[test]
#[cfg_attr(
    miri,
    ignore = "reaches the aws-lc-rs FFI (key generation or encapsulation), which Miri cannot run"
)]
fn k5_pubkey_wrong_length_rejected() {
    let bytes = identity_a().to_recipient().to_bytes();
    for len in [bytes.len() - 1, bytes.len() + 1, 0] {
        let mut b = bytes.clone();
        b.resize(len, 0);
        if len == 0 {
            // No base64 lines at all.
            invalid_pk(Recipient::parse_armored(&armor_bytes(&b)));
        } else {
            assert_eq!(
                invalid_pk(Recipient::parse_armored(&armor_bytes(&b))),
                "wrong length"
            );
        }
    }
}

#[test]
#[cfg_attr(
    miri,
    ignore = "reaches the aws-lc-rs FFI (key generation or encapsulation), which Miri cannot run"
)]
fn k5_pubkey_fingerprint_mismatch_rejected() {
    let good = identity_a().to_recipient().to_armored();
    let fpr = identity_a().to_recipient().fingerprint();
    let mut other = fpr.clone();
    let last = if other.ends_with('0') { "1" } else { "0" };
    other.replace_range(other.len() - 1.., last);
    let bad = good.replace(&fpr, &other);
    assert_eq!(
        invalid_pk(Recipient::parse_armored(&bad)),
        "fingerprint does not match the key"
    );
    // Uppercase hex is not the canonical fingerprint text.
    let upper = good.replace(&fpr, &fpr.to_uppercase());
    if fpr != fpr.to_uppercase() {
        invalid_pk(Recipient::parse_armored(&upper));
    }
}

/// INTENT.md §7.1 item 3: an ML-KEM coefficient ≥ q is rejected when the public key is parsed.
#[test]
#[cfg_attr(
    miri,
    ignore = "reaches the aws-lc-rs FFI (key generation or encapsulation), which Miri cannot run"
)]
fn k5_pubkey_invalid_mlkem_coefficient_rejected() {
    let mut bytes = identity_a().to_recipient().to_bytes();
    // The first 12-bit coefficient of pk_M: byte 0 and the low nibble of byte 1. 4095 >= q = 3329.
    bytes[PK_X_END] = 0xff;
    bytes[PK_X_END + 1] |= 0x0f;
    assert_eq!(
        invalid_pk(Recipient::parse_armored(&armor_bytes(&bytes))),
        "invalid ML-KEM-1024 encapsulation key"
    );
}

/// NIST ACVP ML-KEM-1024 encapsulationKeyCheck: our parse accepts exactly the valid keys.
#[test]
#[cfg_attr(
    miri,
    ignore = "reaches the aws-lc-rs FFI (key generation or encapsulation), which Miri cannot run"
)]
fn k5_pubkey_mlkem_ek_check_matches_acvp() {
    let json: Value =
        serde_json::from_str(&std::fs::read_to_string(testdata("acvp/mlkem1024.json")).unwrap())
            .unwrap();
    let group = json["groups"]
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["function"] == "encapsulationKeyCheck")
        .unwrap();
    let base = identity_a().to_recipient().to_bytes();
    let mut checked = 0;
    for t in group["tests"].as_array().unwrap() {
        let ek = unhex(t["ek"].as_str().unwrap());
        let mut pk = base[..PK_X_END].to_vec();
        pk.extend_from_slice(&ek);
        pk.extend_from_slice(&base[PK_M_END..]);
        let accepted = Recipient::from_bytes(&pk).is_ok();
        assert_eq!(
            accepted,
            t["testPassed"].as_bool().unwrap(),
            "tcId {}",
            t["tcId"]
        );
        checked += 1;
    }
    assert_eq!(checked, 10);
}

#[test]
#[cfg_attr(
    miri,
    ignore = "reaches the aws-lc-rs FFI (key generation or encapsulation), which Miri cannot run"
)]
fn k5_pubkey_x25519_zero_point_rejected() {
    let mut bytes = identity_a().to_recipient().to_bytes();
    bytes[..PK_X_END].fill(0);
    assert_eq!(
        invalid_pk(Recipient::from_bytes(&bytes)),
        "invalid X25519 public key"
    );
}

// ---------------------------------------------------------------------------------------------------------------
// Identity load checks (K5, INTENT-10).
// ---------------------------------------------------------------------------------------------------------------

fn plaintext_of(id: &Identity) -> IdentityPlaintext {
    id.plaintext_for_tests()
}

fn assert_inconsistent(pt: IdentityPlaintext) {
    match Identity::from_plaintext(pt) {
        Err(Error::KeyFile(KeyFileError::InconsistentIdentity)) => {}
        Err(e) => panic!("unexpected error {e:?}"),
        Ok(_) => panic!("inconsistent identity accepted"),
    }
}

#[test]
#[cfg_attr(
    miri,
    ignore = "reaches the aws-lc-rs FFI (key generation or encapsulation), which Miri cannot run"
)]
fn k5_identity_plaintext_roundtrip() {
    let id = Identity::from_plaintext(plaintext_of(identity_a())).unwrap();
    assert_eq!(
        id.to_recipient().to_bytes(),
        identity_a().to_recipient().to_bytes()
    );
}

#[test]
#[cfg_attr(
    miri,
    ignore = "reaches the aws-lc-rs FFI (key generation or encapsulation), which Miri cannot run"
)]
fn k5_inconsistent_identity_rejected() {
    // ML-KEM dk_PKE corrupted: H(ek) and the embedded ek still match, the pairwise check fails.
    let mut pt = plaintext_of(identity_a());
    pt.mlkem_dk.as_mut_slice()[10] ^= 0x01;
    assert_inconsistent(pt);

    // FrodoKEM secret matrix corrupted (sk = s ‖ pk ‖ S^T ‖ pkh): the pairwise check fails.
    let mut pt = plaintext_of(identity_a());
    pt.frodo_sk.as_mut_slice()[FRODO_SK_LEN - 1000] ^= 0x01;
    assert_inconsistent(pt);

    // ML-KEM keys of identity B with the X25519 and FrodoKEM keys of identity A: consistent per component,
    // so this is a valid identity; the checks are per component, not across them.
    let mut pt = plaintext_of(identity_a());
    let b = plaintext_of(identity_b());
    pt.mlkem_dk = b.mlkem_dk;
    pt.mlkem_ek = b.mlkem_ek;
    Identity::from_plaintext(pt).unwrap();
}

#[test]
#[cfg_attr(
    miri,
    ignore = "reaches the aws-lc-rs FFI (key generation or encapsulation), which Miri cannot run"
)]
fn k5_mlkem_dk_hash_check() {
    // H(ek) inside dk modified.
    let mut pt = plaintext_of(identity_a());
    pt.mlkem_dk.as_mut_slice()[MLKEM_DK_EK_END] ^= 0x80;
    assert!(!bool::from(mlkem_dk_hash_ok(pt.mlkem_dk.as_array())));
    assert_inconsistent(pt);
}

/// NIST ACVP ML-KEM-1024 decapsulationKeyCheck ("modified H") matches our INTENT-10 hash check.
#[test]
fn k5_mlkem_dk_hash_check_matches_acvp() {
    let json: Value =
        serde_json::from_str(&std::fs::read_to_string(testdata("acvp/mlkem1024.json")).unwrap())
            .unwrap();
    let group = json["groups"]
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["function"] == "decapsulationKeyCheck")
        .unwrap();
    let mut checked = 0;
    for t in group["tests"].as_array().unwrap() {
        let dk =
            SecretBytes::<MLKEM_DK_LEN>::from_slice(&unhex(t["dk"].as_str().unwrap())).unwrap();
        assert_eq!(
            bool::from(mlkem_dk_hash_ok(dk.as_array())),
            t["testPassed"].as_bool().unwrap(),
            "tcId {}",
            t["tcId"]
        );
        checked += 1;
    }
    assert_eq!(checked, 10);
}

#[test]
#[cfg_attr(
    miri,
    ignore = "reaches the aws-lc-rs FFI (key generation or encapsulation), which Miri cannot run"
)]
fn k5_mlkem_embedded_ek_must_match() {
    // (a) The stored ek is another identity's ek.
    let mut pt = plaintext_of(identity_a());
    pt.mlkem_ek = plaintext_of(identity_b()).mlkem_ek;
    assert_inconsistent(pt);

    // (b) The ek embedded in dk is replaced and H(ek) recomputed, so the FIPS 203 hash check passes, but it no
    //     longer equals the stored ek.
    let mut pt = plaintext_of(identity_a());
    let other_ek = plaintext_of(identity_b()).mlkem_ek;
    let dk = pt.mlkem_dk.as_mut_slice();
    dk[MLKEM_DK_EK_START..MLKEM_DK_EK_END].copy_from_slice(other_ek.as_slice());
    let h = Sha3_256::digest(other_ek.as_slice());
    dk[MLKEM_DK_EK_END..MLKEM_DK_HEK_END].copy_from_slice(&h);
    assert!(bool::from(mlkem_dk_hash_ok(pt.mlkem_dk.as_array())));
    assert_inconsistent(pt);
}

#[test]
#[cfg_attr(
    miri,
    ignore = "reaches the aws-lc-rs FFI (key generation or encapsulation), which Miri cannot run"
)]
fn k5_debug_hides_secrets() {
    let id = identity_a();
    assert_eq!(format!("{id:?}"), "Identity { .. }");
    assert_eq!(format!("{id:#?}"), "Identity { .. }");
    let pt = plaintext_of(id);
    let x_hex: String = pt.x25519_sk.iter().map(|b| format!("{b:02x}")).collect();
    let dbg = format!("{:?} {:?}", pt.mlkem_dk, pt.frodo_sk);
    assert!(!dbg.contains(&x_hex[..8]));
    assert!(dbg.contains("REDACTED"));
    // The recipient is public, but its Debug is short: only the fingerprint.
    let r = format!("{:?}", id.to_recipient());
    assert!(r.contains(&id.to_recipient().fingerprint()));
    assert!(r.len() < 100);
}
