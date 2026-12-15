//! Every size, label and domain separator of the eonseal formats.
//!
//! The values are copied byte for byte from INTENT.md (K2, K5). They are part of the file format and
//! MUST NOT change (INTENT.md §7 rule 8).

/// The age recipient stanza tag of the triple-hybrid recipient type (INTENT.md K2).
pub const STANZA_TAG: &str = "eonseal-h3-v1";

/// The only label returned by `wrap_file_key` (INTENT.md K2, label policy).
pub const LABEL: &str = "eonseal-h3";

/// The domain separator appended to the combiner input (INTENT.md K2).
pub const COMBINER_LABEL: &[u8] = b"eonseal.v1/X25519+MLKEM1024+FrodoKEM1344SHAKE";

/// The HKDF `info` of the key wrapping step (INTENT.md K2).
pub const WRAP_INFO: &[u8] = b"eonseal.v1/wrap";

/// The domain separator of the public key fingerprint (INTENT.md K5).
pub const FPR_DOMAIN: &[u8] = b"eonseal.v1/fpr";

// X25519 (aws-lc-rs `agreement`).
pub const X25519_PK_LEN: usize = 32;
pub const X25519_CT_LEN: usize = 32;
pub const X25519_SS_LEN: usize = 32;
pub const X25519_SK_LEN: usize = 32;

// ML-KEM-1024 (aws-lc-rs `kem::ML_KEM_1024`, FIPS 203).
pub const MLKEM_EK_LEN: usize = 1_568;
pub const MLKEM_CT_LEN: usize = 1_568;
pub const MLKEM_SS_LEN: usize = 32;
pub const MLKEM_DK_LEN: usize = 3_168;

// FrodoKEM-1344-SHAKE (frodo-kem, standard variant).
pub const FRODO_PK_LEN: usize = 21_520;
pub const FRODO_CT_LEN: usize = 21_696;
pub const FRODO_SS_LEN: usize = 32;
pub const FRODO_SK_LEN: usize = 43_088;

/// Length of the combined shared secret `ss` (SHA3-256 output).
pub const SS_LEN: usize = 32;

/// Length of the age file key.
pub const FILE_KEY_LEN: usize = 16;

/// Length of the wrapped file key: 16 bytes of ciphertext and a 16-byte Poly1305 tag.
pub const WRAPPED_LEN: usize = 32;

/// Stanza body: `ct_X ‖ ct_M ‖ ct_F ‖ wrapped`.
pub const STANZA_BODY_LEN: usize = 23_328;
pub const BODY_CT_X_END: usize = 32;
pub const BODY_CT_M_END: usize = 1_600;
pub const BODY_CT_F_END: usize = 23_296;

/// Public key: `pk_X ‖ pk_M ‖ pk_F`.
pub const PUBLIC_KEY_LEN: usize = 23_120;
pub const PK_X_END: usize = 32;
pub const PK_M_END: usize = 1_600;

/// ML-KEM-1024 decapsulation key layout (FIPS 203, k = 4):
/// `dk_PKE[0..1536] ‖ ek[1536..3104] ‖ H(ek)[3104..3136] ‖ z[3136..3168]`.
pub const MLKEM_DK_EK_START: usize = 1_536;
pub const MLKEM_DK_EK_END: usize = 3_104;
pub const MLKEM_DK_HEK_END: usize = 3_136;

/// Version byte of the identity plaintext (INTENT.md K5, D-1).
pub const IDENTITY_VERSION: u8 = 0x01;

/// Identity plaintext: version byte, then four `u32` big-endian length-prefixed fields.
pub const IDENTITY_PLAINTEXT_LEN: usize = 47_873;

/// The fixed scrypt work factor of identity files, on save and as the maximum on load (INTENT.md K5).
pub const SCRYPT_LOG_N: u8 = 20;

/// Minimum passphrase length when a passphrase is set, in Unicode scalar values after NFC (K5).
pub const MIN_PASSPHRASE_CHARS: usize = 12;

/// Decryption refuses a header with more stanzas than this, of any type (K2).
pub const MAX_STANZAS: usize = 256;

/// Encryption refuses more recipients than this (K2, INTENT.md v0.7). age adds one grease stanza to every header
/// it writes, so a file never has more than `MAX_STANZAS` stanzas.
pub const MAX_RECIPIENTS: usize = MAX_STANZAS - 1;

/// Limit on the bytes age may read while it parses the header: 9 MiB (INTENT.md K2).
pub const MAX_HEADER_BYTES: u64 = 9 * 1024 * 1024;

/// The age v1 format string.
pub const AGE_FORMAT: &str = "age-encryption.org/v1";

/// The first line of an armored age file. age detects armor by exactly this prefix.
pub const ARMOR_BEGIN: &str = "-----BEGIN AGE ENCRYPTED FILE-----";

/// The fixed list of recipient stanza tags that `inspect` reports and the decryption policy knows (INTENT.md K6).
pub const KNOWN_TAGS: [&str; 7] = [
    STANZA_TAG,
    "mlkem768x25519",
    "X25519",
    "scrypt",
    "ssh-ed25519",
    "ssh-rsa",
    "mlkem768p256tagv2",
];

/// Foreign (age post-quantum) stanza tags: decrypted only with `--allow-foreign-decrypt` (INTENT.md K2, FR-9).
pub const FOREIGN_TAGS: [&str; 2] = ["mlkem768x25519", "mlkem768p256tagv2"];

/// Legacy (age X25519) stanza tags: decrypted only with `--allow-legacy-decrypt` (INTENT.md K2, FR-9).
pub const LEGACY_TAGS: [&str; 1] = ["X25519"];

/// SSH stanza tags: always refused (no `ssh` feature, INTENT.md K1).
pub const SSH_TAGS: [&str; 2] = ["ssh-ed25519", "ssh-rsa"];

/// The passphrase stanza tag: `decrypt` never opens passphrase-encrypted files (PLAN.md §5.9).
pub const SCRYPT_TAG: &str = "scrypt";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn k2_derived_sizes_match_their_parts() {
        assert_eq!(BODY_CT_X_END, X25519_CT_LEN);
        assert_eq!(BODY_CT_M_END, X25519_CT_LEN + MLKEM_CT_LEN);
        assert_eq!(BODY_CT_F_END, X25519_CT_LEN + MLKEM_CT_LEN + FRODO_CT_LEN);
        assert_eq!(STANZA_BODY_LEN, 32 + 1568 + 21696 + 32);
        assert_eq!(
            STANZA_BODY_LEN,
            X25519_CT_LEN + MLKEM_CT_LEN + FRODO_CT_LEN + WRAPPED_LEN
        );
        assert_eq!(WRAPPED_LEN, FILE_KEY_LEN + 16);
        assert_eq!(PK_X_END, X25519_PK_LEN);
        assert_eq!(PK_M_END, X25519_PK_LEN + MLKEM_EK_LEN);
        assert_eq!(PUBLIC_KEY_LEN, 32 + 1568 + 21520);
        assert_eq!(PUBLIC_KEY_LEN, X25519_PK_LEN + MLKEM_EK_LEN + FRODO_PK_LEN);
        assert_eq!(SS_LEN, 32);
        assert_eq!(X25519_SS_LEN, 32);
        assert_eq!(MLKEM_SS_LEN, 32);
        assert_eq!(FRODO_SS_LEN, 32);
    }

    #[test]
    fn k5_derived_sizes_match_their_parts() {
        assert_eq!(IDENTITY_PLAINTEXT_LEN, 1 + 4 * 4 + 32 + 3168 + 1568 + 43088);
        assert_eq!(
            IDENTITY_PLAINTEXT_LEN,
            1 + 4 * 4 + X25519_SK_LEN + MLKEM_DK_LEN + MLKEM_EK_LEN + FRODO_SK_LEN
        );
        assert_eq!(MLKEM_DK_EK_END - MLKEM_DK_EK_START, MLKEM_EK_LEN);
        assert_eq!(MLKEM_DK_HEK_END - MLKEM_DK_EK_END, 32);
        assert_eq!(MLKEM_DK_LEN - MLKEM_DK_HEK_END, 32);
    }

    #[test]
    fn k2_labels_and_separators_are_exact() {
        assert_eq!(STANZA_TAG.as_bytes(), b"eonseal-h3-v1");
        assert_eq!(LABEL.as_bytes(), b"eonseal-h3");
        assert_eq!(
            COMBINER_LABEL,
            b"eonseal.v1/X25519+MLKEM1024+FrodoKEM1344SHAKE"
        );
        assert_eq!(WRAP_INFO, b"eonseal.v1/wrap");
        assert_eq!(FPR_DOMAIN, b"eonseal.v1/fpr");
    }

    #[test]
    fn k2_resource_limits() {
        assert_eq!(MAX_STANZAS, 256);
        assert_eq!(MAX_RECIPIENTS, 255);
        assert_eq!(MAX_HEADER_BYTES, 9_437_184);
    }
}
