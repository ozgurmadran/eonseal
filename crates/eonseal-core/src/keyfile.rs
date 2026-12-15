//! Identity files (INTENT.md K5, D-1, D-2) and passphrase rules.
//!
//! The identity plaintext is the version byte `0x01`, then four fields in this order, each a `u32` big-endian
//! length followed by the key bytes: X25519 secret key (32), ML-KEM-1024 decapsulation key (3,168), ML-KEM-1024
//! encapsulation key (1,568), FrodoKEM-1344 secret key (43,088). 47,873 bytes in total; every length must equal
//! its size and trailing bytes are rejected.
//!
//! The plaintext is stored as an ASCII-armored age file encrypted to the age scrypt recipient with the fixed
//! work factor log N = 20, so the official `age` tool can open it too.

use std::io::{Read, Write};
use std::iter;

use age::armor::{ArmoredReader, ArmoredWriter, Format};
use age::secrecy::{ExposeSecret, SecretString};
use age::{DecryptError, Decryptor, Encryptor};
use unicode_normalization::UnicodeNormalization;
use zeroize::{Zeroize, Zeroizing};

use crate::consts::{
    FRODO_SK_LEN, IDENTITY_PLAINTEXT_LEN, IDENTITY_VERSION, MIN_PASSPHRASE_CHARS, MLKEM_DK_LEN,
    MLKEM_EK_LEN, SCRYPT_LOG_N, X25519_SK_LEN,
};
use crate::error::{Error, KeyFileError};
use crate::secret::SecretBytes;

/// The decoded identity plaintext: the four component keys, each in a zeroizing buffer.
pub(crate) struct IdentityPlaintext {
    pub(crate) x25519_sk: Zeroizing<[u8; X25519_SK_LEN]>,
    pub(crate) mlkem_dk: SecretBytes<MLKEM_DK_LEN>,
    pub(crate) mlkem_ek: Box<[u8; MLKEM_EK_LEN]>,
    pub(crate) frodo_sk: SecretBytes<FRODO_SK_LEN>,
}

/// Encodes the identity plaintext (D-1).
pub(crate) fn encode(pt: &IdentityPlaintext) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(IDENTITY_PLAINTEXT_LEN));
    out.push(IDENTITY_VERSION);
    for field in [
        pt.x25519_sk.as_slice(),
        pt.mlkem_dk.as_slice(),
        pt.mlkem_ek.as_slice(),
        pt.frodo_sk.as_slice(),
    ] {
        // Every field is far below 4 GiB; the lengths are constants.
        let len = u32::try_from(field.len()).unwrap_or(u32::MAX);
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(field);
    }
    out
}

/// Decodes the identity plaintext (D-1). Any deviation is [`KeyFileError::InvalidIdentity`].
pub(crate) fn decode(buf: &[u8]) -> Result<IdentityPlaintext, KeyFileError> {
    const INVALID: KeyFileError = KeyFileError::InvalidIdentity;
    let (version, mut rest) = buf.split_first().ok_or(INVALID)?;
    if *version != IDENTITY_VERSION {
        return Err(INVALID);
    }
    let x25519_sk = take_field::<X25519_SK_LEN>(&mut rest).ok_or(INVALID)?;
    let mlkem_dk = take_field::<MLKEM_DK_LEN>(&mut rest).ok_or(INVALID)?;
    let mlkem_ek = take_field::<MLKEM_EK_LEN>(&mut rest).ok_or(INVALID)?;
    let frodo_sk = take_field::<FRODO_SK_LEN>(&mut rest).ok_or(INVALID)?;
    if !rest.is_empty() {
        return Err(INVALID);
    }
    let mut x = Zeroizing::new([0u8; X25519_SK_LEN]);
    x.copy_from_slice(x25519_sk);
    Ok(IdentityPlaintext {
        x25519_sk: x,
        mlkem_dk: SecretBytes::from_slice(mlkem_dk).ok_or(INVALID)?,
        mlkem_ek: Box::new(*mlkem_ek),
        frodo_sk: SecretBytes::from_slice(frodo_sk).ok_or(INVALID)?,
    })
}

/// Takes one `u32` big-endian length-prefixed field of exactly `N` bytes from the front of `rest`.
fn take_field<'a, const N: usize>(rest: &mut &'a [u8]) -> Option<&'a [u8; N]> {
    let (len, after_len) = rest.split_first_chunk::<4>()?;
    if usize::try_from(u32::from_be_bytes(*len)).ok()? != N {
        return None;
    }
    let (field, after_field) = after_len.split_first_chunk::<N>()?;
    *rest = after_field;
    Some(field)
}

// ---------------------------------------------------------------------------------------------------------------
// Passphrases (INTENT.md K5).
// ---------------------------------------------------------------------------------------------------------------

/// Normalizes a passphrase to Unicode NFC, so the same typed passphrase gives the same bytes on every system.
pub(crate) fn normalize_passphrase(passphrase: &SecretString) -> SecretString {
    let input = passphrase.expose_secret();
    // Reserve enough room that the buffer never reallocates (which would leave copies behind) in practice.
    let mut nfc = String::with_capacity(input.len().saturating_mul(3).saturating_add(16));
    nfc.extend(input.nfc());
    let normalized = SecretString::from(nfc.as_str());
    nfc.zeroize();
    normalized
}

/// The rule for setting a passphrase: not empty and at least 12 Unicode scalar values after NFC. Loading does
/// not apply it.
pub(crate) fn check_new_passphrase(normalized: &SecretString) -> Result<(), KeyFileError> {
    if normalized.expose_secret().chars().count() < MIN_PASSPHRASE_CHARS {
        return Err(KeyFileError::WeakPassphrase);
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------------------------
// The armored, scrypt-encrypted identity file (D-2).
// ---------------------------------------------------------------------------------------------------------------

/// Encrypts the identity plaintext to the age scrypt recipient at log N = 20 and armors it.
///
/// `normalized` must already be NFC-normalized and checked with [`check_new_passphrase`].
pub(crate) fn seal(plaintext: &[u8], normalized: SecretString) -> Result<Vec<u8>, Error> {
    let mut recipient = age::scrypt::Recipient::new(normalized);
    recipient.set_work_factor(SCRYPT_LOG_N);
    let encryptor = Encryptor::with_recipients(iter::once(&recipient as &dyn age::Recipient))
        .map_err(|_| Error::internal("scrypt recipient"))?;
    let mut out = Vec::with_capacity(70_000);
    let armored = ArmoredWriter::wrap_output(&mut out, Format::AsciiArmor)?;
    let mut writer = encryptor.wrap_output(armored)?;
    writer.write_all(plaintext)?;
    let armored = writer.finish()?;
    armored.finish()?;
    Ok(out)
}

/// Decrypts an identity file with an NFC-normalized passphrase. The maximum accepted work factor is fixed at
/// 20, so a slower machine never refuses a file that eonseal wrote (INTENT.md K5).
pub(crate) fn open(file: &[u8], normalized: SecretString) -> Result<Zeroizing<Vec<u8>>, Error> {
    open_with_max_work_factor(file, normalized, SCRYPT_LOG_N)
}

pub(crate) fn open_with_max_work_factor(
    file: &[u8],
    normalized: SecretString,
    max_log_n: u8,
) -> Result<Zeroizing<Vec<u8>>, Error> {
    let decryptor = Decryptor::new_buffered(ArmoredReader::new(file))
        .map_err(|_| KeyFileError::InvalidIdentity)?;
    if !decryptor.is_scrypt() {
        return Err(KeyFileError::InvalidIdentity.into());
    }
    let mut identity = age::scrypt::Identity::new(normalized);
    identity.set_max_work_factor(max_log_n);
    let mut reader = decryptor
        .decrypt(iter::once(&identity as &dyn age::Identity))
        .map_err(|e| match e {
            DecryptError::ExcessiveWork { .. } => KeyFileError::ExcessiveWorkFactor,
            DecryptError::InvalidHeader | DecryptError::UnknownFormat => {
                KeyFileError::InvalidIdentity
            }
            _ => KeyFileError::WrongPassphraseOrCorrupt,
        })?;

    // Read at most one byte more than a valid plaintext into a buffer that never reallocates.
    let limit = IDENTITY_PLAINTEXT_LEN.saturating_add(1);
    let mut buf = Zeroizing::new(vec![0u8; limit]);
    let mut filled = 0usize;
    while let Some(dst) = buf.get_mut(filled..) {
        if dst.is_empty() {
            break;
        }
        match reader.read(dst) {
            Ok(0) => break,
            Ok(n) => filled = filled.saturating_add(n),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            // A payload error after the header MAC verified: the file is corrupted.
            Err(_) => return Err(KeyFileError::WrongPassphraseOrCorrupt.into()),
        }
    }
    if filled != IDENTITY_PLAINTEXT_LEN {
        return Err(KeyFileError::InvalidIdentity.into());
    }
    buf.truncate(filled);
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> IdentityPlaintext {
        IdentityPlaintext {
            x25519_sk: Zeroizing::new([1u8; X25519_SK_LEN]),
            mlkem_dk: SecretBytes::from_slice(&[2u8; MLKEM_DK_LEN]).unwrap(),
            mlkem_ek: Box::new([3u8; MLKEM_EK_LEN]),
            frodo_sk: SecretBytes::from_slice(&[4u8; FRODO_SK_LEN]).unwrap(),
        }
    }

    #[test]
    fn k5_identity_plaintext_layout() {
        let enc = encode(&sample());
        assert_eq!(enc.len(), IDENTITY_PLAINTEXT_LEN);
        assert_eq!(enc[0], 0x01);
        assert_eq!(&enc[1..5], &32u32.to_be_bytes());
        assert_eq!(&enc[5..37], &[1u8; 32]);
        assert_eq!(&enc[37..41], &3168u32.to_be_bytes());
        assert_eq!(&enc[41 + 3168..45 + 3168], &1568u32.to_be_bytes());
        assert_eq!(
            &enc[45 + 3168 + 1568..49 + 3168 + 1568],
            &43088u32.to_be_bytes()
        );
        let dec = decode(&enc).unwrap();
        assert_eq!(*dec.x25519_sk, [1u8; 32]);
        assert_eq!(dec.mlkem_dk.as_slice(), &[2u8; MLKEM_DK_LEN][..]);
        assert_eq!(dec.mlkem_ek.as_slice(), &[3u8; MLKEM_EK_LEN][..]);
        assert_eq!(dec.frodo_sk.as_slice(), &[4u8; FRODO_SK_LEN][..]);
    }

    #[test]
    fn k5_identity_trailing_bytes_rejected() {
        let mut enc = encode(&sample()).to_vec();
        enc.push(0);
        assert_eq!(decode(&enc).err(), Some(KeyFileError::InvalidIdentity));
    }

    #[test]
    fn k5_identity_wrong_length_rejected() {
        let enc = encode(&sample()).to_vec();
        // Truncated.
        assert_eq!(
            decode(&enc[..enc.len() - 1]).err(),
            Some(KeyFileError::InvalidIdentity)
        );
        assert_eq!(decode(&[]).err(), Some(KeyFileError::InvalidIdentity));
        // A length field that does not equal its constant.
        let mut bad = enc.clone();
        bad[4] = 31;
        assert_eq!(decode(&bad).err(), Some(KeyFileError::InvalidIdentity));
        // Unknown version.
        let mut bad = enc;
        bad[0] = 0x02;
        assert_eq!(decode(&bad).err(), Some(KeyFileError::InvalidIdentity));
    }

    #[test]
    fn k5_empty_passphrase_rejected() {
        let p = normalize_passphrase(&SecretString::from(""));
        assert_eq!(check_new_passphrase(&p), Err(KeyFileError::WeakPassphrase));
    }

    #[test]
    fn k5_short_passphrase_rejected_on_save() {
        let p = normalize_passphrase(&SecretString::from("elevenchars"));
        assert_eq!(check_new_passphrase(&p), Err(KeyFileError::WeakPassphrase));
        let p = normalize_passphrase(&SecretString::from("twelve chars"));
        assert_eq!(check_new_passphrase(&p), Ok(()));
        // Counted as Unicode scalar values after NFC: "e" + U+0301 is one character after NFC.
        let decomposed = "e\u{301}".repeat(11);
        let p = normalize_passphrase(&SecretString::from(decomposed.as_str()));
        assert_eq!(p.expose_secret().chars().count(), 11);
        assert_eq!(check_new_passphrase(&p), Err(KeyFileError::WeakPassphrase));
    }

    #[test]
    fn k5_passphrase_normalized_to_nfc() {
        let nfd = SecretString::from("cafe\u{301} cre\u{300}me bru\u{302}le\u{301}e");
        let nfc = SecretString::from("caf\u{e9} cr\u{e8}me br\u{fb}l\u{e9}e");
        assert_eq!(
            normalize_passphrase(&nfd).expose_secret(),
            nfc.expose_secret()
        );
        assert_eq!(
            normalize_passphrase(&nfc).expose_secret(),
            nfc.expose_secret()
        );
    }
}
