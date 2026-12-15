//! The `eonseal-h3-v1` recipient type (INTENT.md K2): X25519 + ML-KEM-1024 + FrodoKEM-1344-SHAKE.
//!
//! This module holds the only cryptographic design of eonseal: the three-way combiner, the key wrapping and the
//! stanza layout. They are implemented byte for byte as INTENT.md K2 defines them (§7 rule 8). All LWE and
//! Module-LWE mathematics stays inside `frodo-kem` and `aws-lc-rs` (§7.1).
//!
//! Shared secrets (`ss_X`, `ss_M`, `ss_F`) go only into the combiner. They are never logged, never compared with
//! each other, and never used for anything else (§7.1 item 4).

use aws_lc_rs::agreement::{self, PrivateKey, UnparsedPublicKey, X25519};
use aws_lc_rs::kem::{
    Ciphertext as MlKemCiphertext, DecapsulationKey, EncapsulationKey, ML_KEM_1024,
};
use chacha20poly1305::aead::AeadInOut;
use chacha20poly1305::{ChaCha20Poly1305, KeyInit};
use frodo_kem::Algorithm as FrodoAlgorithm;
use hkdf::Hkdf;
use sha2::Sha256;
use sha3::{Digest, Sha3_256};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use crate::consts::{
    BODY_CT_F_END, BODY_CT_M_END, BODY_CT_X_END, COMBINER_LABEL, FILE_KEY_LEN, FRODO_CT_LEN,
    FRODO_PK_LEN, FRODO_SS_LEN, MLKEM_CT_LEN, MLKEM_EK_LEN, MLKEM_SS_LEN, PK_M_END, PK_X_END,
    PUBLIC_KEY_LEN, SS_LEN, STANZA_BODY_LEN, WRAP_INFO, WRAPPED_LEN, X25519_CT_LEN, X25519_PK_LEN,
    X25519_SS_LEN,
};
use crate::rng;

/// The FrodoKEM parameter set: FrodoKEM-1344-SHAKE, standard variant (not eFrodoKEM; §7.1 item 2).
pub(crate) const FRODO: FrodoAlgorithm = FrodoAlgorithm::FrodoKem1344Shake;

/// Why an `eonseal-h3-v1` operation failed. Never carries secret data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub(crate) enum Hybrid3Error {
    /// The stanza is malformed: arguments present, wrong body length, or a low-order `ct_X` (INTENT.md K2).
    #[error("malformed eonseal-h3-v1 stanza: {0}")]
    Format(&'static str),
    /// A component library failed unexpectedly.
    #[error("eonseal-h3-v1 internal failure: {0}")]
    Internal(&'static str),
}

// ---------------------------------------------------------------------------------------------------------------
// Pure functions (no RNG, no I/O). Known-answer tested by T4a.
// ---------------------------------------------------------------------------------------------------------------

/// The K2 combiner:
/// `ss = SHA3-256(ss_F ‖ ss_M ‖ ss_X ‖ ct_F ‖ ct_M ‖ ct_X ‖ pk_F ‖ pk_M ‖ pk_X ‖ LABEL)`.
///
/// Every argument has a fixed length, so the concatenation is unambiguous. The ciphertexts are hashed too: the
/// X-Wing optimization of leaving them out is deliberately not applied (INTENT.md K2).
#[allow(clippy::too_many_arguments)]
pub(crate) fn combine(
    ss_f: &[u8; FRODO_SS_LEN],
    ss_m: &[u8; MLKEM_SS_LEN],
    ss_x: &[u8; X25519_SS_LEN],
    ct_f: &[u8; FRODO_CT_LEN],
    ct_m: &[u8; MLKEM_CT_LEN],
    ct_x: &[u8; X25519_CT_LEN],
    pk_f: &[u8; FRODO_PK_LEN],
    pk_m: &[u8; MLKEM_EK_LEN],
    pk_x: &[u8; X25519_PK_LEN],
) -> Zeroizing<[u8; SS_LEN]> {
    let mut hasher = Sha3_256::new();
    hasher.update(ss_f);
    hasher.update(ss_m);
    hasher.update(ss_x);
    hasher.update(ct_f);
    hasher.update(ct_m);
    hasher.update(ct_x);
    hasher.update(pk_f);
    hasher.update(pk_m);
    hasher.update(pk_x);
    hasher.update(COMBINER_LABEL);
    let mut digest = hasher.finalize();
    let mut ss = Zeroizing::new([0u8; SS_LEN]);
    copy_exact(ss.as_mut_slice(), digest.as_slice());
    digest.as_mut_slice().zeroize();
    ss
}

/// `wrap_key = HKDF-SHA256(ikm = ss, salt = "", info = "eonseal.v1/wrap", L = 32)`.
fn wrap_key(ss: &[u8; SS_LEN]) -> Result<Zeroizing<[u8; 32]>, Hybrid3Error> {
    // An empty salt equals HKDF's default salt of HashLen zero bytes (RFC 5869 §2.2).
    let hk = Hkdf::<Sha256>::new(Some(&[]), ss);
    let mut okm = Zeroizing::new([0u8; 32]);
    hk.expand(WRAP_INFO, okm.as_mut_slice())
        .map_err(|_| Hybrid3Error::Internal("HKDF expand"))?;
    Ok(okm)
}

/// The all-zero nonce. Safe because every stanza uses a fresh ephemeral key and fresh encapsulations (K2).
const WRAP_NONCE: [u8; 12] = [0u8; 12];

/// `wrapped = ChaCha20-Poly1305.Seal(key = wrap_key, nonce = 0^12, aad = "", plaintext = file_key)`: 16 bytes of
/// ciphertext followed by the 16-byte tag.
pub(crate) fn wrap(
    ss: &[u8; SS_LEN],
    file_key: &[u8; FILE_KEY_LEN],
) -> Result<[u8; WRAPPED_LEN], Hybrid3Error> {
    let key = wrap_key(ss)?;
    let cipher = ChaCha20Poly1305::new((&*key).into());
    let mut buf = Zeroizing::new(*file_key);
    let tag = cipher
        .encrypt_inout_detached((&WRAP_NONCE).into(), &[], buf.as_mut_slice().into())
        .map_err(|_| Hybrid3Error::Internal("AEAD seal"))?;
    let mut wrapped = [0u8; WRAPPED_LEN];
    for (out, byte) in wrapped.iter_mut().zip(buf.iter().chain(tag.iter())) {
        *out = *byte;
    }
    Ok(wrapped)
}

/// The inverse of [`wrap`]. Returns `None` if the tag does not verify: the stanza is not for this identity.
pub(crate) fn unwrap(
    ss: &[u8; SS_LEN],
    wrapped: &[u8; WRAPPED_LEN],
) -> Result<Option<Zeroizing<[u8; FILE_KEY_LEN]>>, Hybrid3Error> {
    let key = wrap_key(ss)?;
    let cipher = ChaCha20Poly1305::new((&*key).into());
    let (ct, tag) = wrapped.split_at(FILE_KEY_LEN);
    let tag: &[u8; 16] = tag
        .try_into()
        .map_err(|_| Hybrid3Error::Internal("tag length"))?;
    let mut buf = Zeroizing::new([0u8; FILE_KEY_LEN]);
    copy_exact(buf.as_mut_slice(), ct);
    match cipher.decrypt_inout_detached(
        (&WRAP_NONCE).into(),
        &[],
        buf.as_mut_slice().into(),
        tag.into(),
    ) {
        Ok(()) => Ok(Some(buf)),
        Err(_) => Ok(None),
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Public and secret key components.
// ---------------------------------------------------------------------------------------------------------------

/// The parsed components of a recipient public key `pk = pk_X ‖ pk_M ‖ pk_F`.
pub(crate) struct PublicParts {
    pk_x: [u8; X25519_PK_LEN],
    pk_m: Box<[u8; MLKEM_EK_LEN]>,
    pk_f: Box<[u8; FRODO_PK_LEN]>,
    mlkem: EncapsulationKey,
    frodo: frodo_kem::EncryptionKey,
}

impl PublicParts {
    /// Parses the 23,120-byte public key. Each component goes through its own crate's constructor (§7.1 item 3):
    /// - X25519: the all-zero point and any point for which a test agreement fails are rejected;
    /// - ML-KEM-1024: one trial encapsulation runs, because `aws-lc-rs` checks the FIPS 203 coefficient bound at
    ///   `encapsulate()`, not at `EncapsulationKey::new`;
    /// - FrodoKEM-1344-SHAKE: `encryption_key_from_bytes`.
    pub(crate) fn from_bytes(pk: &[u8]) -> Result<Self, &'static str> {
        if pk.len() != PUBLIC_KEY_LEN {
            return Err("wrong length");
        }
        let pk_x: [u8; X25519_PK_LEN] = field(pk, 0).ok_or("wrong length")?;
        let pk_m: Box<[u8; MLKEM_EK_LEN]> = boxed_field(pk, PK_X_END).ok_or("wrong length")?;
        let pk_f: Box<[u8; FRODO_PK_LEN]> = boxed_field(pk, PK_M_END).ok_or("wrong length")?;

        check_x25519_public(&pk_x)?;

        let mlkem = EncapsulationKey::new(&ML_KEM_1024, pk_m.as_slice())
            .map_err(|_| "invalid ML-KEM-1024 encapsulation key")?;
        // Trial encapsulation; the result is discarded.
        mlkem
            .encapsulate()
            .map_err(|_| "invalid ML-KEM-1024 encapsulation key")?;

        let frodo = FRODO
            .encryption_key_from_bytes(pk_f.as_slice())
            .map_err(|_| "invalid FrodoKEM-1344 public key")?;

        Ok(Self {
            pk_x,
            pk_m,
            pk_f,
            mlkem,
            frodo,
        })
    }

    /// The ML-KEM-1024 encapsulation key bytes `pk_M`.
    pub(crate) fn pk_m(&self) -> &[u8; MLKEM_EK_LEN] {
        &self.pk_m
    }

    /// The public key bytes `pk_X ‖ pk_M ‖ pk_F`.
    pub(crate) fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(PUBLIC_KEY_LEN);
        out.extend_from_slice(&self.pk_x);
        out.extend_from_slice(self.pk_m.as_slice());
        out.extend_from_slice(self.pk_f.as_slice());
        out
    }
}

/// Rejects the all-zero point and any point for which an agreement with a fresh ephemeral key fails.
fn check_x25519_public(pk_x: &[u8; X25519_PK_LEN]) -> Result<(), &'static str> {
    const INVALID: &str = "invalid X25519 public key";
    if bool::from(pk_x.ct_eq(&[0u8; X25519_PK_LEN])) {
        return Err(INVALID);
    }
    let e = PrivateKey::generate(&X25519).map_err(|_| INVALID)?;
    let ss = x25519_agree(&e, pk_x).map_err(|_| INVALID)?;
    drop(ss);
    Ok(())
}

/// The secret components of an identity. The bytes for saving live in `Identity`.
pub(crate) struct SecretParts {
    pub(crate) x: PrivateKey,
    pub(crate) mlkem: DecapsulationKey,
    pub(crate) frodo: frodo_kem::DecryptionKey,
}

// ---------------------------------------------------------------------------------------------------------------
// Encap and Decap.
// ---------------------------------------------------------------------------------------------------------------

/// X25519 `agree` into a zeroizing buffer. Fails if `agree` fails or the result is all zero bytes.
fn x25519_agree(
    sk: &PrivateKey,
    peer: &[u8; X25519_PK_LEN],
) -> Result<Zeroizing<[u8; X25519_SS_LEN]>, ()> {
    let ss = agreement::agree(sk, UnparsedPublicKey::new(&X25519, peer), (), |k| {
        let mut out = Zeroizing::new([0u8; X25519_SS_LEN]);
        if k.len() != X25519_SS_LEN {
            return Err(());
        }
        copy_exact(out.as_mut_slice(), k);
        Ok(out)
    })?;
    // Defense in depth: aws-lc-rs already rejects low-order points (INTENT.md Appendix A).
    if bool::from(ss.ct_eq(&[0u8; X25519_SS_LEN])) {
        return Err(());
    }
    Ok(ss)
}

/// K2 Encap and wrap: returns the stanza body `ct_X ‖ ct_M ‖ ct_F ‖ wrapped` (23,328 bytes).
pub(crate) fn encapsulate(
    pk: &PublicParts,
    file_key: &[u8; FILE_KEY_LEN],
) -> Result<Vec<u8>, Hybrid3Error> {
    // X25519: ephemeral secret e from the CSPRNG (aws-lc-rs DRBG), ct_X = X25519(e, base point).
    let e = PrivateKey::generate(&X25519).map_err(|_| Hybrid3Error::Internal("X25519 keygen"))?;
    let ct_x_pub = e
        .compute_public_key()
        .map_err(|_| Hybrid3Error::Internal("X25519 public key"))?;
    let ct_x: [u8; X25519_CT_LEN] = ct_x_pub
        .as_ref()
        .try_into()
        .map_err(|_| Hybrid3Error::Internal("X25519 public key length"))?;
    let ss_x =
        x25519_agree(&e, &pk.pk_x).map_err(|()| Hybrid3Error::Internal("X25519 agreement"))?;

    // ML-KEM-1024.
    let (ct_m, ss_m) = pk
        .mlkem
        .encapsulate()
        .map_err(|_| Hybrid3Error::Internal("ML-KEM-1024 encapsulation"))?;
    let ct_m: &[u8; MLKEM_CT_LEN] = ct_m
        .as_ref()
        .try_into()
        .map_err(|_| Hybrid3Error::Internal("ML-KEM-1024 ciphertext length"))?;
    let ss_m = secret_array::<MLKEM_SS_LEN>(ss_m.as_ref())
        .ok_or(Hybrid3Error::Internal("ML-KEM-1024 secret length"))?;

    // FrodoKEM-1344-SHAKE, RNG-based API only (K2, K8).
    let (ct_f, ss_f) = pk
        .frodo
        .encapsulate_with_rng(&mut rng::os())
        .map_err(|_| Hybrid3Error::Internal("FrodoKEM-1344 encapsulation"))?;
    let ct_f: &[u8; FRODO_CT_LEN] = ct_f
        .value()
        .try_into()
        .map_err(|_| Hybrid3Error::Internal("FrodoKEM-1344 ciphertext length"))?;
    let ss_f = secret_array::<FRODO_SS_LEN>(ss_f.value())
        .ok_or(Hybrid3Error::Internal("FrodoKEM-1344 secret length"))?;

    let ss = combine(
        &ss_f, &ss_m, &ss_x, ct_f, ct_m, &ct_x, &pk.pk_f, &pk.pk_m, &pk.pk_x,
    );
    let wrapped = wrap(&ss, file_key)?;

    let mut body = Vec::with_capacity(STANZA_BODY_LEN);
    body.extend_from_slice(&ct_x);
    body.extend_from_slice(ct_m);
    body.extend_from_slice(ct_f);
    body.extend_from_slice(&wrapped);
    Ok(body)
}

/// K2 Decap of one stanza body with the identity's own secret and public components.
///
/// - `Err(Format)`: wrong body length or a low-order `ct_X` (INTENT.md K2, INTENT-11).
/// - `Ok(None)`: the AEAD does not open, so the stanza is not for this identity ("no match").
/// - `Ok(Some(file_key))`: success.
///
/// The caller has already checked the tag and that the stanza has no arguments.
pub(crate) fn decapsulate(
    sk: &SecretParts,
    own: &PublicParts,
    body: &[u8],
) -> Result<Option<Zeroizing<[u8; FILE_KEY_LEN]>>, Hybrid3Error> {
    if body.len() != STANZA_BODY_LEN {
        return Err(Hybrid3Error::Format("body length is not 23,328 bytes"));
    }
    let ct_x: [u8; X25519_CT_LEN] = field(body, 0).ok_or(Hybrid3Error::Format("body"))?;
    let ct_m: &[u8; MLKEM_CT_LEN] =
        field_ref(body, BODY_CT_X_END).ok_or(Hybrid3Error::Format("body"))?;
    let ct_f: &[u8; FRODO_CT_LEN] =
        field_ref(body, BODY_CT_M_END).ok_or(Hybrid3Error::Format("body"))?;
    let wrapped: [u8; WRAPPED_LEN] =
        field(body, BODY_CT_F_END).ok_or(Hybrid3Error::Format("body"))?;

    // An honest encryptor never produces a low-order ct_X: a format error, not "no match" (INTENT-11).
    let ss_x = x25519_agree(&sk.x, &ct_x)
        .map_err(|()| Hybrid3Error::Format("X25519 agreement failed (low-order ct_X)"))?;

    // Implicit rejection: both KEMs always return a secret for a well-formed ciphertext (§7.1 item 1).
    let ss_m = sk
        .mlkem
        .decapsulate(MlKemCiphertext::from(ct_m.as_slice()))
        .map_err(|_| Hybrid3Error::Internal("ML-KEM-1024 decapsulation"))?;
    let ss_m = secret_array::<MLKEM_SS_LEN>(ss_m.as_ref())
        .ok_or(Hybrid3Error::Internal("ML-KEM-1024 secret length"))?;

    let ct_f_parsed = FRODO
        .ciphertext_from_bytes(ct_f.as_slice())
        .map_err(|_| Hybrid3Error::Internal("FrodoKEM-1344 ciphertext"))?;
    let (ss_f, mut mu) = FRODO
        .decapsulate(&sk.frodo, &ct_f_parsed)
        .map_err(|_| Hybrid3Error::Internal("FrodoKEM-1344 decapsulation"))?;
    mu.zeroize();
    let ss_f = secret_array::<FRODO_SS_LEN>(ss_f.value())
        .ok_or(Hybrid3Error::Internal("FrodoKEM-1344 secret length"))?;

    let ss = combine(
        &ss_f, &ss_m, &ss_x, ct_f, ct_m, &ct_x, &own.pk_f, &own.pk_m, &own.pk_x,
    );
    unwrap(&ss, &wrapped)
}

// ---------------------------------------------------------------------------------------------------------------
// Helpers that never panic and never index.
// ---------------------------------------------------------------------------------------------------------------

/// Copies `src` into `dst` when the lengths are equal; does nothing otherwise. Callers pass equal lengths.
fn copy_exact(dst: &mut [u8], src: &[u8]) {
    if dst.len() == src.len() {
        for (d, s) in dst.iter_mut().zip(src) {
            *d = *s;
        }
    }
}

/// A copy of `buf[start..start + N]`, or `None` if out of range.
pub(crate) fn field<const N: usize>(buf: &[u8], start: usize) -> Option<[u8; N]> {
    field_ref::<N>(buf, start).copied()
}

/// A reference to `buf[start..start + N]`, or `None` if out of range.
pub(crate) fn field_ref<const N: usize>(buf: &[u8], start: usize) -> Option<&[u8; N]> {
    buf.get(start..start.checked_add(N)?)?.try_into().ok()
}

/// A boxed copy of `buf[start..start + N]`, or `None` if out of range. Large keys stay off the stack.
pub(crate) fn boxed_field<const N: usize>(buf: &[u8], start: usize) -> Option<Box<[u8; N]>> {
    let slice = buf.get(start..start.checked_add(N)?)?;
    slice.to_vec().into_boxed_slice().try_into().ok()
}

/// A zeroizing copy of a secret of exactly `N` bytes.
pub(crate) fn secret_array<const N: usize>(src: &[u8]) -> Option<Zeroizing<[u8; N]>> {
    if src.len() != N {
        return None;
    }
    let mut out = Zeroizing::new([0u8; N]);
    copy_exact(out.as_mut_slice(), src);
    Some(out)
}
