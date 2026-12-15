//! Identities (private keys) of the `eonseal-h3-v1` type: generate, save, load, load checks and the
//! `age::Identity` impl (INTENT.md K2 Decap, K5).

use std::fmt;
use std::io;
use std::path::Path;

use age::DecryptError;
use age::secrecy::SecretString;
use age_core::format::{FileKey, Stanza};
use aws_lc_rs::agreement::{self, PrivateKey, UnparsedPublicKey, X25519};
use aws_lc_rs::encoding::{AsBigEndian, Curve25519SeedBin};
use aws_lc_rs::kem::{DecapsulationKey, EncapsulationKey, ML_KEM_1024};
use sha3::{Digest, Sha3_256};
use subtle::{Choice, ConstantTimeEq};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::consts::{
    FRODO_SK_LEN, MAX_STANZAS, MLKEM_DK_EK_END, MLKEM_DK_EK_START, MLKEM_DK_HEK_END, MLKEM_DK_LEN,
    MLKEM_EK_LEN, PUBLIC_KEY_LEN, STANZA_TAG, X25519_SK_LEN,
};
use crate::error::{Error, KeyFileError};
use crate::fsutil::{self, Overwrite};
use crate::hybrid3::{self, FRODO, Hybrid3Error, PublicParts, SecretParts, secret_array};
use crate::keyfile::{self, IdentityPlaintext};
use crate::recipient::Recipient;
use crate::rng;
use crate::secret::SecretBytes;

/// The largest identity file accepted on load. A valid armored identity file is about 64 KB.
const MAX_IDENTITY_FILE_LEN: u64 = 1024 * 1024;

/// An `eonseal-h3-v1` identity: the secret keys of X25519, ML-KEM-1024 and FrodoKEM-1344-SHAKE.
///
/// Opaque. `Debug` prints `Identity { .. }`. The key bytes are held in zeroizing buffers and wiped on drop; the
/// `aws-lc-rs` key objects are cleansed by AWS-LC when they are freed.
pub struct Identity {
    secret: SecretParts,
    public: Recipient,
    x25519_sk: Zeroizing<[u8; X25519_SK_LEN]>,
    mlkem_dk: SecretBytes<MLKEM_DK_LEN>,
}

impl Identity {
    /// Generates a new triple-hybrid identity. It passes the load checks before it is returned.
    pub fn generate() -> Result<Self, Error> {
        let x = PrivateKey::generate(&X25519).map_err(|_| Error::internal("X25519 keygen"))?;
        let seed: Curve25519SeedBin<'static> = x
            .as_be_bytes()
            .map_err(|_| Error::internal("X25519 export"))?;
        let x25519_sk = secret_array::<X25519_SK_LEN>(seed.as_ref())
            .ok_or_else(|| Error::internal("X25519 export length"))?;
        drop(seed);

        let dk = DecapsulationKey::generate(&ML_KEM_1024)
            .map_err(|_| Error::internal("ML-KEM-1024 keygen"))?;
        let dk_bytes = dk
            .key_bytes()
            .map_err(|_| Error::internal("ML-KEM-1024 export"))?;
        let mlkem_dk = SecretBytes::<MLKEM_DK_LEN>::from_slice(dk_bytes.as_ref())
            .ok_or_else(|| Error::internal("ML-KEM-1024 export length"))?;
        drop(dk_bytes);
        let ek = dk
            .encapsulation_key()
            .map_err(|_| Error::internal("ML-KEM-1024 encapsulation key"))?;
        let ek_bytes = ek
            .key_bytes()
            .map_err(|_| Error::internal("ML-KEM-1024 encapsulation key export"))?;
        let mlkem_ek: Box<[u8; MLKEM_EK_LEN]> = hybrid3::boxed_field(ek_bytes.as_ref(), 0)
            .ok_or_else(|| Error::internal("ML-KEM-1024 encapsulation key length"))?;

        let (_frodo_pk, frodo_sk) = FRODO.generate_keypair(&mut rng::os());
        let frodo_sk_bytes = SecretBytes::<FRODO_SK_LEN>::from_slice(frodo_sk.value())
            .ok_or_else(|| Error::internal("FrodoKEM-1344 export length"))?;
        drop(frodo_sk);

        let pt = IdentityPlaintext {
            x25519_sk,
            mlkem_dk,
            mlkem_ek,
            frodo_sk: frodo_sk_bytes,
        };
        Self::from_plaintext(pt).map_err(|e| match e {
            // A freshly generated identity must pass its own checks.
            Error::KeyFile(_) => Error::internal("generated identity failed its checks"),
            other => other,
        })
    }

    /// The public key of this identity.
    #[must_use]
    pub fn to_recipient(&self) -> Recipient {
        self.public.clone()
    }

    /// Loads an identity file (INTENT.md K5): the Unix permission check, NFC normalization of the passphrase,
    /// scrypt with a maximum work factor of 20, the plaintext format, and every load check.
    pub fn load(path: &Path, passphrase: SecretString) -> Result<Self, Error> {
        fsutil::check_private_file(path)?;
        let file = read_limited(path, MAX_IDENTITY_FILE_LEN)?;
        let normalized = keyfile::normalize_passphrase(&passphrase);
        drop(passphrase);
        let pt = keyfile::open(&file, normalized)?;
        let parts = keyfile::decode(&pt)?;
        Self::from_plaintext(parts)
    }

    /// Saves the identity to `path`, passphrase-encrypted (INTENT.md K5): the passphrase is NFC-normalized and
    /// must have at least 12 characters; scrypt uses log N = 20; the file is written atomically with mode 0600
    /// on Unix, and missing parent directories are created with mode 0700. An existing file is replaced
    /// atomically; the CLI decides whether that is allowed.
    pub fn save(&self, path: &Path, passphrase: SecretString) -> Result<(), Error> {
        let normalized = keyfile::normalize_passphrase(&passphrase);
        drop(passphrase);
        keyfile::check_new_passphrase(&normalized)?;
        let pt = keyfile::encode(&self.plaintext()?);
        let file = keyfile::seal(&pt, normalized)?;
        if let Some(parent) = path.parent() {
            fsutil::create_private_dir_all(parent)?;
        }
        fsutil::write_atomic(path, Overwrite::Replace, |f| {
            io::Write::write_all(f, &file)?;
            Ok(())
        })
    }

    #[cfg(test)]
    pub(crate) fn plaintext_for_tests(&self) -> IdentityPlaintext {
        self.plaintext().unwrap()
    }

    /// The identity plaintext for saving.
    fn plaintext(&self) -> Result<IdentityPlaintext, Error> {
        let mut x25519_sk = Zeroizing::new([0u8; X25519_SK_LEN]);
        x25519_sk.copy_from_slice(self.x25519_sk.as_slice());
        let mlkem_ek: Box<[u8; MLKEM_EK_LEN]> =
            hybrid3::boxed_field(self.public.parts().pk_m().as_slice(), 0)
                .ok_or_else(|| Error::internal("ML-KEM-1024 encapsulation key length"))?;
        let frodo_sk = SecretBytes::<FRODO_SK_LEN>::from_slice(self.secret.frodo.value())
            .ok_or_else(|| Error::internal("FrodoKEM-1344 secret key length"))?;
        Ok(IdentityPlaintext {
            x25519_sk,
            mlkem_dk: SecretBytes::from_slice(self.mlkem_dk.as_slice())
                .ok_or_else(|| Error::internal("ML-KEM-1024 secret key length"))?,
            mlkem_ek,
            frodo_sk,
        })
    }

    /// Builds an identity from its plaintext and runs every K5 load check. Any failure is
    /// [`KeyFileError::InconsistentIdentity`]; the error never says which component failed.
    pub(crate) fn from_plaintext(pt: IdentityPlaintext) -> Result<Self, Error> {
        const INCONSISTENT: KeyFileError = KeyFileError::InconsistentIdentity;

        // X25519: recompute the public key; a test agreement with a fresh ephemeral key must give the same
        // secret on both sides.
        let x =
            PrivateKey::from_private_key(&X25519, pt.x25519_sk.as_slice()).map_err(inconsistent)?;
        let pk_x_pub = x.compute_public_key().map_err(inconsistent)?;
        let pk_x: [u8; 32] = pk_x_pub.as_ref().try_into().map_err(inconsistent)?;
        let mut ok = x25519_pairwise(&x, &pk_x)?;

        // ML-KEM-1024, FIPS 203 layout dk = dk_PKE ‖ ek ‖ H(ek) ‖ z (INTENT-10): the embedded ek equals the stored
        // ek, and H(ek) = SHA3-256(embedded ek).
        ok &= mlkem_dk_hash_ok(pt.mlkem_dk.as_array());
        let embedded_ek = pt
            .mlkem_dk
            .as_slice()
            .get(MLKEM_DK_EK_START..MLKEM_DK_EK_END)
            .ok_or(INCONSISTENT)?;
        ok &= embedded_ek.ct_eq(pt.mlkem_ek.as_slice());

        // ML-KEM-1024 pairwise: encapsulate to the stored ek, decapsulate with the stored dk.
        let dk =
            DecapsulationKey::new(&ML_KEM_1024, pt.mlkem_dk.as_slice()).map_err(inconsistent)?;
        let ek =
            EncapsulationKey::new(&ML_KEM_1024, pt.mlkem_ek.as_slice()).map_err(inconsistent)?;
        let (ct, ss1) = ek.encapsulate().map_err(inconsistent)?;
        let ss2 = dk
            .decapsulate(ct.as_ref().into())
            .map_err(|_| Error::from(INCONSISTENT))?;
        ok &= ss1.as_ref().ct_eq(ss2.as_ref());
        drop((ss1, ss2));

        // FrodoKEM-1344 pairwise: derive the public key, encapsulate to it, decapsulate with the secret key.
        let frodo_sk = FRODO
            .decryption_key_from_bytes(pt.frodo_sk.as_slice())
            .map_err(inconsistent)?;
        let frodo_pk = FRODO.encryption_key_from_decryption_key(&frodo_sk);
        let (ct, ss1) = frodo_pk
            .encapsulate_with_rng(&mut rng::os())
            .map_err(inconsistent)?;
        let (ss2, mut mu) = FRODO.decapsulate(&frodo_sk, &ct).map_err(inconsistent)?;
        mu.zeroize();
        ok &= ss1.value().ct_eq(ss2.value());
        drop((ss1, ss2));

        if !bool::from(ok) {
            return Err(INCONSISTENT.into());
        }

        // The public key pk_X ‖ pk_M ‖ pk_F, parsed like any recipient (includes the trial encapsulation).
        let mut pk = Vec::with_capacity(PUBLIC_KEY_LEN);
        pk.extend_from_slice(&pk_x);
        pk.extend_from_slice(pt.mlkem_ek.as_slice());
        pk.extend_from_slice(frodo_pk.value());
        let public = PublicParts::from_bytes(&pk).map_err(|_| Error::from(INCONSISTENT))?;

        let IdentityPlaintext {
            x25519_sk,
            mlkem_dk,
            ..
        } = pt;
        Ok(Self {
            secret: SecretParts {
                x,
                mlkem: dk,
                frodo: frodo_sk,
            },
            public: Recipient::from_parts(public),
            x25519_sk,
            mlkem_dk,
        })
    }
}

/// Maps any component failure during the load checks to the one undifferentiated key file error (K5).
fn inconsistent<E>(_: E) -> Error {
    KeyFileError::InconsistentIdentity.into()
}

/// The FIPS 203 decapsulation key hash check (INTENT-10): `SHA3-256(dk[1536..3104]) == dk[3104..3136]`.
pub(crate) fn mlkem_dk_hash_ok(dk: &[u8; MLKEM_DK_LEN]) -> Choice {
    let (Some(ek), Some(h)) = (
        dk.get(MLKEM_DK_EK_START..MLKEM_DK_EK_END),
        dk.get(MLKEM_DK_EK_END..MLKEM_DK_HEK_END),
    ) else {
        return Choice::from(0);
    };
    let mut digest = Sha3_256::digest(ek);
    let ok = digest.as_slice().ct_eq(h);
    digest.as_mut_slice().zeroize();
    ok
}

/// A test agreement between the identity's X25519 key and a fresh ephemeral key: both sides must derive the
/// same secret.
fn x25519_pairwise(x: &PrivateKey, pk_x: &[u8; 32]) -> Result<Choice, Error> {
    let e = PrivateKey::generate(&X25519).map_err(inconsistent)?;
    let e_pub = e.compute_public_key().map_err(inconsistent)?;
    let s1 = agreement::agree(
        x,
        UnparsedPublicKey::new(&X25519, e_pub.as_ref()),
        (),
        |k| Ok(Zeroizing::new(k.to_vec())),
    )
    .map_err(inconsistent)?;
    let s2 = agreement::agree(&e, UnparsedPublicKey::new(&X25519, pk_x), (), |k| {
        Ok(Zeroizing::new(k.to_vec()))
    })
    .map_err(inconsistent)?;
    Ok(s1.as_slice().ct_eq(s2.as_slice()))
}

fn read_limited(path: &Path, limit: u64) -> Result<Vec<u8>, Error> {
    use std::io::Read;
    let file = std::fs::File::open(path)?;
    let mut buf = Vec::new();
    file.take(limit.saturating_add(1)).read_to_end(&mut buf)?;
    if u64::try_from(buf.len()).unwrap_or(u64::MAX) > limit {
        return Err(KeyFileError::InvalidIdentity.into());
    }
    Ok(buf)
}

impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Identity { .. }")
    }
}

impl Zeroize for Identity {
    fn zeroize(&mut self) {
        self.x25519_sk.zeroize();
        self.mlkem_dk.zeroize();
        self.secret.frodo.zeroize();
    }
}

// Every secret field wipes itself on drop: the `Zeroizing` buffers, the FrodoKEM key (`ZeroizeOnDrop`), and the
// `aws-lc-rs` keys (cleansed by AWS-LC when freed).
impl ZeroizeOnDrop for Identity {}

/// A stanza format error or resource-limit violation, carried through age as an I/O error of kind
/// `InvalidData` and mapped to [`Error::Corrupted`].
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub(crate) struct FormatViolation(pub(crate) &'static str);

/// An unexpected component failure during decapsulation, mapped to [`Error::Internal`].
#[derive(Debug, thiserror::Error)]
#[error("eonseal-h3-v1 decapsulation failed: {0}")]
pub(crate) struct DecapsulationFailed(pub(crate) &'static str);

pub(crate) fn format_violation(reason: &'static str) -> DecryptError {
    DecryptError::Io(io::Error::new(
        io::ErrorKind::InvalidData,
        FormatViolation(reason),
    ))
}

impl age::Identity for Identity {
    /// K2 Decap of one stanza.
    fn unwrap_stanza(&self, stanza: &Stanza) -> Option<Result<FileKey, DecryptError>> {
        if stanza.tag != STANZA_TAG {
            return None;
        }
        if !stanza.args.is_empty() {
            return Some(Err(format_violation("eonseal-h3-v1 stanza has arguments")));
        }
        match hybrid3::decapsulate(&self.secret, self.public.parts(), &stanza.body) {
            Ok(Some(key)) => Some(Ok(FileKey::init_with_mut(|fk| *fk = *key))),
            Ok(None) => None,
            Err(Hybrid3Error::Format(reason)) => Some(Err(format_violation(reason))),
            Err(Hybrid3Error::Internal(reason)) => Some(Err(DecryptError::Io(io::Error::other(
                DecapsulationFailed(reason),
            )))),
        }
    }

    /// Refuses a header with more than 256 stanzas of any type, before any decapsulation (INTENT.md K2).
    fn unwrap_stanzas(&self, stanzas: &[Stanza]) -> Option<Result<FileKey, DecryptError>> {
        if stanzas.len() > MAX_STANZAS {
            return Some(Err(format_violation("more than 256 stanzas")));
        }
        stanzas.iter().find_map(|stanza| self.unwrap_stanza(stanza))
    }
}
