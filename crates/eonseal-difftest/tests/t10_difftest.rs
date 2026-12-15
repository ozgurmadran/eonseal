//! T10 (INTENT.md K9): `frodo-kem` against the FrodoKEM-1344-SHAKE C reference code, on random inputs. Key
//! generation, encapsulation, decapsulation and implicit rejection must match byte for byte.
//!
//! A mismatch is a stop condition (PLAN.md §0.3): report it, do not "fix" either side.
//!
//! - `EONSEAL_DIFFTEST_CASES`: number of cases (default 1,000).
//! - `EONSEAL_DIFFTEST_SEED`: the base seed as 16 hex digits, to replay a reported run (default: random).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::convert::Infallible;
use std::sync::atomic::{AtomicUsize, Ordering};

use eonseal_difftest::{CT_LEN, ENCAPS_RANDOM_LEN, KEYGEN_RANDOM_LEN, PK_LEN, SK_LEN, SS_LEN};
use frodo_kem::{Algorithm, Ciphertext, DecryptionKey, EncryptionKey};
use rand_core::{TryCryptoRng, TryRng};

const ALG: Algorithm = Algorithm::FrodoKem1344Shake;
const DEFAULT_CASES: usize = 1_000;
const MU_LEN: usize = 32;

/// SplitMix64: a deterministic generator for test inputs only (never for keys outside tests, INTENT.md K8).
struct SplitMix64(u64);

impl SplitMix64 {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn fill(&mut self, out: &mut [u8]) {
        for chunk in out.chunks_mut(8) {
            let bytes = self.next().to_le_bytes();
            chunk.copy_from_slice(&bytes[..chunk.len()]);
        }
    }

    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % u64::try_from(n).unwrap()).unwrap()
    }
}

/// Hands `frodo-kem` exactly the given bytes, as the C side gets them from `randombytes()`.
struct FixedRng<'a> {
    bytes: &'a [u8],
}

impl TryRng for FixedRng<'_> {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        panic!("frodo-kem asked for a u32; the C reference only uses randombytes()")
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        panic!("frodo-kem asked for a u64; the C reference only uses randombytes()")
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        assert!(
            dst.len() <= self.bytes.len(),
            "frodo-kem asked for more random bytes than the C reference takes"
        );
        let (now, rest) = self.bytes.split_at(dst.len());
        dst.copy_from_slice(now);
        self.bytes = rest;
        Ok(())
    }
}

impl TryCryptoRng for FixedRng<'_> {}

fn seed() -> u64 {
    if let Ok(hex) = std::env::var("EONSEAL_DIFFTEST_SEED") {
        return u64::from_str_radix(hex.trim(), 16).expect("EONSEAL_DIFFTEST_SEED: 16 hex digits");
    }
    let mut bytes = [0u8; 8];
    getrandom::fill(&mut bytes).unwrap();
    u64::from_le_bytes(bytes)
}

fn cases() -> usize {
    std::env::var("EONSEAL_DIFFTEST_CASES")
        .map(|n| n.trim().parse().expect("EONSEAL_DIFFTEST_CASES: a number"))
        .unwrap_or(DEFAULT_CASES)
}

/// One case. Returns a description of the first difference, if any.
fn run_case(seed: u64, case: u64) -> Result<(), String> {
    let mut inputs = SplitMix64(seed ^ case.wrapping_mul(0xd1b5_4a32_d192_ed03));
    let mut keygen_random = [0u8; KEYGEN_RANDOM_LEN];
    inputs.fill(&mut keygen_random);
    let mut encaps_random = [0u8; ENCAPS_RANDOM_LEN];
    inputs.fill(&mut encaps_random);
    let (mu, salt) = encaps_random.split_at(MU_LEN);
    let flip_byte = inputs.below(CT_LEN);
    let flip_bit = 1u8 << inputs.below(8);

    // Key generation.
    let (c_pk, c_sk) =
        eonseal_difftest::keypair(&keygen_random).map_err(|e| format!("C keygen: {e:?}"))?;
    let mut rng = FixedRng {
        bytes: &keygen_random,
    };
    let (r_pk, r_sk) = ALG.generate_keypair(&mut rng);
    if !rng.bytes.is_empty() {
        return Err("frodo-kem keygen took fewer random bytes than the C reference".to_owned());
    }
    if r_pk.value() != c_pk.as_slice() {
        return Err("keygen: public keys differ".to_owned());
    }
    if r_sk.value() != c_sk.as_slice() {
        return Err("keygen: secret keys differ".to_owned());
    }
    // eonseal recomputes the public key from the secret key on every identity load (INTENT.md K5).
    if ALG.encryption_key_from_decryption_key(&r_sk).value() != c_pk.as_slice() {
        return Err("encryption_key_from_decryption_key differs from the C public key".to_owned());
    }

    // Encapsulation with the same mu and salt, to keys parsed from the C bytes.
    let c_pk_arr: &[u8; PK_LEN] = c_pk.as_slice().try_into().unwrap();
    let (c_ct, c_ss) = eonseal_difftest::encapsulate(c_pk_arr, &encaps_random)
        .map_err(|e| format!("C encaps: {e:?}"))?;
    let pk = EncryptionKey::from_bytes(ALG, &c_pk).map_err(|e| format!("parse pk: {e}"))?;
    let (r_ct, r_ss) = ALG
        .encapsulate(&pk, mu, salt)
        .map_err(|e| format!("frodo-kem encaps: {e}"))?;
    if r_ct.value() != c_ct.as_slice() {
        return Err("encaps: ciphertexts differ".to_owned());
    }
    if r_ss.value() != c_ss.as_slice() {
        return Err("encaps: shared secrets differ".to_owned());
    }

    // Decapsulation, with the secret key parsed from the C bytes.
    let sk = DecryptionKey::from_bytes(ALG, &c_sk).map_err(|e| format!("parse sk: {e}"))?;
    let c_sk_arr: &[u8; SK_LEN] = c_sk.as_slice().try_into().unwrap();
    let c_ct_arr: &[u8; CT_LEN] = c_ct.as_slice().try_into().unwrap();
    let c_dss = eonseal_difftest::decapsulate(c_ct_arr, c_sk_arr)
        .map_err(|e| format!("C decaps: {e:?}"))?;
    let ct = Ciphertext::from_bytes(ALG, &c_ct).map_err(|e| format!("parse ct: {e}"))?;
    let (r_dss, r_mu) = ALG
        .decapsulate(&sk, &ct)
        .map_err(|e| format!("frodo-kem decaps: {e}"))?;
    if c_dss != c_ss || r_dss.value() != c_ss.as_slice() {
        return Err("decaps: shared secrets differ from encaps".to_owned());
    }
    if r_mu != mu {
        return Err("decaps: frodo-kem returned a different mu".to_owned());
    }

    // Implicit rejection: one flipped bit in the ciphertext.
    let mut bad = c_ct.clone();
    bad[flip_byte] ^= flip_bit;
    let bad_arr: &[u8; CT_LEN] = bad.as_slice().try_into().unwrap();
    let c_rss = eonseal_difftest::decapsulate(bad_arr, c_sk_arr)
        .map_err(|e| format!("C decaps (modified ct): {e:?}"))?;
    let bad_ct =
        Ciphertext::from_bytes(ALG, &bad).map_err(|e| format!("parse modified ct: {e}"))?;
    let (r_rss, _) = ALG
        .decapsulate(&sk, &bad_ct)
        .map_err(|e| format!("frodo-kem decaps (modified ct): {e}"))?;
    if r_rss.value() != c_rss.as_slice() {
        return Err(format!(
            "implicit rejection: shared secrets differ (byte {flip_byte}, mask {flip_bit:#04x})"
        ));
    }
    let rejected: [u8; SS_LEN] = c_rss;
    if rejected == c_ss {
        return Err(
            "implicit rejection: the modified ciphertext gave the real shared secret".to_owned(),
        );
    }
    Ok(())
}

#[test]
fn t10_frodo_kem_matches_c_reference() {
    let seed = seed();
    let cases = cases();
    eprintln!("T10: {cases} cases, EONSEAL_DIFFTEST_SEED={seed:016x}");
    let next = AtomicUsize::new(0);
    let threads = std::thread::available_parallelism().map_or(2, |n| n.get());
    let failures: Vec<String> = std::thread::scope(|scope| {
        let workers: Vec<_> = (0..threads)
            .map(|_| {
                scope.spawn(|| {
                    let mut failures = Vec::new();
                    loop {
                        let case = next.fetch_add(1, Ordering::Relaxed);
                        if case >= cases {
                            return failures;
                        }
                        if let Err(why) = run_case(seed, u64::try_from(case).unwrap()) {
                            failures.push(format!("case {case}: {why}"));
                        }
                    }
                })
            })
            .collect();
        workers
            .into_iter()
            .flat_map(|w| w.join().unwrap())
            .collect()
    });
    assert!(
        failures.is_empty(),
        "T10 MISMATCH (stop condition, PLAN.md §0.3), seed {seed:016x}:\n{}",
        failures.join("\n")
    );
    eprintln!("T10: all {cases} cases match");
}

/// The wrapper itself: the C code must take exactly the queued random bytes.
#[test]
fn t10_c_wrapper_checks_random_consumption() {
    let random = [7u8; KEYGEN_RANDOM_LEN];
    let (pk, sk) = eonseal_difftest::keypair(&random).unwrap();
    assert_eq!((pk.len(), sk.len()), (PK_LEN, SK_LEN));
    // Same input, same keys.
    assert_eq!(eonseal_difftest::keypair(&random).unwrap(), (pk, sk));
}
