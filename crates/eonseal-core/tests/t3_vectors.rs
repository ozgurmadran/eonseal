//! T3: component vectors through the APIs eonseal uses (INTENT.md T3, D-6, D-7).
//!
//! - FrodoKEM-1344-SHAKE: all 100 official KAT vectors: `encryption_key_from_decryption_key(sk) == pk` and
//!   `decapsulate(sk, ct) == ss` (D-6; key generation and encapsulation are covered by T10).
//! - ML-KEM-1024: the NIST ACVP decapsulation cases (dk, c -> k), including implicit rejection (D-7).
//! - X25519: RFC 7748 §5.2 and §6.1.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::HashMap;
use std::path::PathBuf;

use aws_lc_rs::agreement::{self, PrivateKey, UnparsedPublicKey, X25519};
use aws_lc_rs::kem::{Ciphertext, DecapsulationKey, ML_KEM_1024};
use frodo_kem::Algorithm;

fn testdata(rel: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata")
        .join(rel)
}

fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2));
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn t3_frodokem_kat() {
    let alg = Algorithm::FrodoKem1344Shake;
    let text = std::fs::read_to_string(testdata("kat/PQCkemKAT_43088_shake.rsp")).unwrap();
    let mut vectors: Vec<HashMap<&str, &str>> = Vec::new();
    for line in text.lines() {
        let Some((k, v)) = line.split_once(" = ") else {
            continue;
        };
        if k == "count" {
            vectors.push(HashMap::new());
        } else if let Some(cur) = vectors.last_mut() {
            cur.insert(k, v);
        }
    }
    assert_eq!(vectors.len(), 100);
    for (i, v) in vectors.iter().enumerate() {
        let pk = unhex(v["pk"]);
        let sk_bytes = unhex(v["sk"]);
        let ct_bytes = unhex(v["ct"]);
        let ss = unhex(v["ss"]);
        assert_eq!(
            (pk.len(), sk_bytes.len(), ct_bytes.len(), ss.len()),
            (21_520, 43_088, 21_696, 32)
        );
        let sk = alg.decryption_key_from_bytes(&sk_bytes).unwrap();
        assert_eq!(
            alg.encryption_key_from_decryption_key(&sk).value(),
            pk.as_slice(),
            "vector {i}: pk"
        );
        let ct = alg.ciphertext_from_bytes(&ct_bytes).unwrap();
        let (got, _mu) = alg.decapsulate(&sk, &ct).unwrap();
        assert_eq!(got.value(), ss.as_slice(), "vector {i}: ss");
    }
}

#[test]
fn t3_mlkem1024_decaps_vectors() {
    let json: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(testdata("acvp/mlkem1024.json")).unwrap())
            .unwrap();
    let group = json["groups"]
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["function"] == "decapsulation")
        .unwrap();
    let mut implicit_rejections = 0;
    let tests = group["tests"].as_array().unwrap();
    assert_eq!(tests.len(), 10);
    for t in tests {
        let dk = DecapsulationKey::new(&ML_KEM_1024, &unhex(t["dk"].as_str().unwrap())).unwrap();
        let c = unhex(t["c"].as_str().unwrap());
        let k = unhex(t["k"].as_str().unwrap());
        let got = dk.decapsulate(Ciphertext::from(c.as_slice())).unwrap();
        assert_eq!(got.as_ref(), k.as_slice(), "tcId {}", t["tcId"]);
        if !t["testPassed"].as_bool().unwrap() {
            implicit_rejections += 1;
        }
    }
    // The "modified ciphertext" cases check implicit rejection.
    assert!(implicit_rejections > 0);
}

fn x25519(scalar: &[u8], u: &[u8]) -> Vec<u8> {
    let sk = PrivateKey::from_private_key(&X25519, scalar).unwrap();
    agreement::agree(&sk, UnparsedPublicKey::new(&X25519, u), (), |k| {
        Ok(k.to_vec())
    })
    .unwrap()
}

#[test]
fn t3_x25519_rfc7748() {
    let text = std::fs::read_to_string(testdata("x25519/rfc7748.txt")).unwrap();
    let v: HashMap<&str, Vec<u8>> = text
        .lines()
        .filter(|l| !l.starts_with('#'))
        .filter_map(|l| l.split_once(" = "))
        .map(|(k, h)| (k, unhex(h)))
        .collect();

    // §5.2 scalar multiplication. vector1.u has the high bit set; implementations mask it.
    for n in ["vector1", "vector2"] {
        assert_eq!(
            x25519(&v[&*format!("{n}.scalar")], &v[&*format!("{n}.u")]),
            v[&*format!("{n}.out")],
            "{n}"
        );
    }

    // §5.2 iterated test: k = u = 9; repeat (k, u) = (X25519(k, u), k).
    let mut k = [0u8; 32];
    k[0] = 9;
    let mut u = k;
    for i in 1..=1000 {
        let r = x25519(&k, &u);
        u = k;
        k.copy_from_slice(&r);
        if i == 1 {
            assert_eq!(k.to_vec(), v["iterated.1"]);
        }
    }
    assert_eq!(k.to_vec(), v["iterated.1000"]);

    // §6.1 Diffie-Hellman, through the key restore path that identities use.
    let alice = PrivateKey::from_private_key(&X25519, &v["dh.alice_private"]).unwrap();
    let bob = PrivateKey::from_private_key(&X25519, &v["dh.bob_private"]).unwrap();
    assert_eq!(
        alice.compute_public_key().unwrap().as_ref(),
        v["dh.alice_public"].as_slice()
    );
    assert_eq!(
        bob.compute_public_key().unwrap().as_ref(),
        v["dh.bob_public"].as_slice()
    );
    assert_eq!(
        x25519(&v["dh.alice_private"], &v["dh.bob_public"]),
        v["dh.shared"]
    );
    assert_eq!(
        x25519(&v["dh.bob_private"], &v["dh.alice_public"]),
        v["dh.shared"]
    );
}
