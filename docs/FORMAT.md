# eonseal file format

eonseal writes standard **age v1** files (`age-encryption.org/v1`). It has no file format of its own: the header
structure, the header MAC, the file key and the payload encryption are age's, implemented by the Rust `age`
crate 0.13.0. eonseal adds exactly one recipient stanza type, `eonseal-h3-v1`, and defines two key file formats.

[INTENT.md](../INTENT.md) is the binding source for everything in this file. Section 2 is copied from it word for
word; the other sections restate it. If this file and INTENT.md ever differ, INTENT.md is right.

## 1. age v1 (reference)

The format is specified at <https://age-encryption.org/v1> (the C2SP age specification). In short:

```
age-encryption.org/v1
-> <stanza type> [arguments ...]
<stanza body: base64 without padding, 64 columns per line, the last line shorter than 64 columns>
-> ... (one stanza per recipient)
--- <header MAC, base64>
<binary payload>
```

- **File key:** 16 random bytes, the same for all recipients. Each recipient stanza wraps it for one recipient.
- **Header MAC:** HMAC-SHA256 over the header up to and including `---`, with a key derived by HKDF-SHA256 from
  the file key (info `header`).
- **Payload:** a random 16-byte nonce, then the plaintext encrypted with ChaCha20-Poly1305 in 64 KiB chunks
  (the STREAM construction). The payload key is derived by HKDF-SHA256 from the file key with the nonce as salt
  (info `payload`). Each chunk nonce is a counter plus a last-chunk flag, so truncation, reordering and appended
  data are detected.
- **Grease:** age 0.13 adds one stanza with a random type ending in `-grease` to every header it writes (except
  passphrase files). Readers ignore it. This is why eonseal refuses more than 255 recipients: 255 recipients make
  256 stanzas.
- **Armor:** `eonseal encrypt --armor` writes the age ASCII armor: `-----BEGIN AGE ENCRYPTED FILE-----`, the
  whole binary file in padded base64 at 64 columns, `-----END AGE ENCRYPTED FILE-----`. age writes the platform's
  line endings (CRLF on Windows); readers accept both. A file is read as armored exactly when it starts with the
  `BEGIN` line; `decrypt`, `inspect` and `rekey` accept both forms, and `rekey` keeps the form it found.

A file that eonseal writes looks like this (one recipient; the stanza body is shortened here):

```
age-encryption.org/v1
-> eonseal-h3-v1
<about 31.8 KB of base64: the 23,328-byte stanza body>
-> <random>-grease <random arguments>
<a short random body>
--- <header MAC>
<payload>
```

The official age tools read the header of such a file and list its recipient type (`age-inspect`), but cannot
decrypt it: they do not know the `eonseal-h3-v1` type. An age plugin for that is planned (milestone M6).

## 2. Recipient type `eonseal-h3-v1` (INTENT.md K2, verbatim)

The following text is INTENT.md v0.7, section K2, unchanged. Its notes addressed to the implementer ("verify …")
were resolved during the build; section 2.1 says how. References such as K7, A1 or Appendix A point into
INTENT.md.

**Components and their sources (using any other source requires human approval):**

| Component | Crate | Public key | Ciphertext | Shared secret |
|---|---|---|---|---|
| X25519 | `aws-lc-rs` (`agreement`) | 32 B | 32 B (ephemeral public key) | 32 B |
| ML-KEM-1024 (FIPS 203) | `aws-lc-rs` (`kem::ML_KEM_1024`) | 1,568 B | 1,568 B | 32 B |
| FrodoKEM-1344-SHAKE (ISO, standard variant, **not eFrodo**) | `frodo-kem` (RustCrypto, only the `frodo1344shake` feature) | 21,520 B | 21,696 B | 32 B |

- **Why ML-KEM comes from `aws-lc-rs`:** Taking ML-KEM and FrodoKEM from different codebases means one library
  bug cannot affect both components. `aws-lc-rs` can also be built in FIPS mode (A4).
  - The RustCrypto `ml-kem` crate is **not used by `eonseal-h3-v1`**. Its own README states it has not been
    independently audited. It is still compiled into the binary, because the `age` crate depends on it for its
    own `mlkem768x25519` recipient; that is expected and acceptable.
- **FrodoKEM variant:** The SHAKE variant is used for matrix generation. This avoids depending on AES hardware
  support and keeps the code on a single hash family.

**Encapsulation (Encap) — recipient public key `pk = pk_X ‖ pk_M ‖ pk_F`:**
```
e            ← X25519 ephemeral secret key (CSPRNG)
ct_X         ← X25519(e, base point)
ss_X         ← X25519(e, pk_X)          ; ERROR if agree() fails or the result is all zero bytes (low-order point)
(ct_M, ss_M) ← ML-KEM-1024.Encaps(pk_M)
(ct_F, ss_F) ← FrodoKEM-1344-SHAKE.Encaps(pk_F)   ; production code uses only the RNG-based API

ss           ← SHA3-256( ss_F ‖ ss_M ‖ ss_X ‖ ct_F ‖ ct_M ‖ ct_X ‖ pk_F ‖ pk_M ‖ pk_X ‖ LABEL )
LABEL        = ASCII "eonseal.v1/X25519+MLKEM1024+FrodoKEM1344SHAKE"
```
- This combiner generalizes the **universal combiner** from the CFRG hybrid KEM draft (UG framework:
  `KDF(ss_PQ ‖ ss_T ‖ ct_PQ ‖ ct_T ‖ ek_PQ ‖ ek_T ‖ label)`) to three components.
- Every field has a fixed length, so the concatenation is unambiguous.
- `aws-lc-rs`'s `agreement::agree` already rejects the low-order point u = 0 (verified, Appendix A). During
  encapsulation its error is an encryption error; during decapsulation it is a format error (see Decap). The
  explicit all-zero check stays as defense in depth.
- **MUST:** The combiner does not deviate from this definition. For example, the X-Wing optimization of leaving
  ciphertexts out of the hash is **not applied**; that optimization has only been proven for ML-KEM.
- This combiner is the only "own design" part and gets a dedicated review in the external audit (M5).

**Wrapping the file key:**
```
wrap_key  ← HKDF-SHA256(ikm = ss, salt = "", info = "eonseal.v1/wrap", L = 32)
wrapped   ← ChaCha20-Poly1305.Seal(key = wrap_key, nonce = 0^12, aad = "", plaintext = file_key)   ; 16 + 16 = 32 B
```
- Each stanza uses a fresh ephemeral key and fresh encapsulations, so the all-zero nonce is safe.
- **MUST:** The combiner and the wrap step are implemented as **pure functions** with no RNG and no I/O, for
  example `combine(ss_F, ss_M, ss_X, ct_F, ct_M, ct_X, pk_F, pk_M, pk_X) -> [u8; 32]` and
  `wrap(ss, file_key) -> [u8; 32]`. This makes them testable with fixed known-answer vectors (T4a), even though
  `aws-lc-rs` offers no deterministic ML-KEM encapsulation.

**Stanza layout:**
```
-> eonseal-h3-v1
<body: ct_X(32) ‖ ct_M(1,568) ‖ ct_F(21,696) ‖ wrapped(32) = 23,328 bytes, base64 per the age rules>
```
- There are no arguments. For anonymity, **no** key identifier or fingerprint goes into the stanza.

**Decapsulation (Decap):**
- If the stanza type is not `eonseal-h3-v1`, it does not concern this identity.
- If the stanza has arguments, or the body length is not exactly 23,328 bytes, it is a **format error**.
- If X25519 `agree(sk_X, ct_X)` fails or yields all zero bytes, it is a **format error**, the same error class as a
  wrong body length, not "no match". An honest encryptor never produces a low-order `ct_X`, so such a stanza is
  corrupted or forged; K7 keeps that case apart from "no matching key".
- Decapsulate the ML-KEM and FrodoKEM components. Thanks to implicit rejection, they always return a secret.
  Then recompute `ss` and open the AEAD.
- If the AEAD does not open, the result is "not for this identity" (no match). This is not an error message,
  because with anonymous recipients every identity tries every stanza.

**Label policy:**
- **MUST:** `wrap_file_key` returns the label set `{"eonseal-h3"}`. This way, this recipient type can only be combined
  with recipients of the same type.
- **MUST NOT:** No other recipient type may be added to the same file. If one were, the file's security would drop
  to that of the weakest recipient.
  - Standard age `mlkem768x25519` recipients are refused at runtime by age's label check (verified).
  - X25519 and SSH recipients cannot be constructed as encrypting recipients in our build at all (K1).
- On decryption, other recipient types are rejected by default. For import and migration only, they are allowed
  behind an explicit flag with a warning: `--allow-foreign-decrypt` (age PQ) or `--allow-legacy-decrypt` (X25519).

**Resource limits (anyone can send a decryptor a file, see A1):**
- **MUST:** Decryption refuses a header with more than **256 stanzas** of any type. This is a format error, raised
  before any decapsulation. The count comes from the stanza list that age passes to the identity
  (`age::Identity::unwrap_stanzas`; verify the method in age 0.13), never from parsing the header ourselves.
- **MUST:** Encryption refuses more than **255** recipients. age adds one grease stanza (a random `…-grease` tag)
  to every header, so 255 recipients make 256 stanzas and eonseal never writes a file it would refuse to open.
- **MUST:** While age reads the header (`age::Decryptor::new`), the input (after armor decoding) passes through a
  counting reader that fails after 9 MiB. 256 stanzas need about 8.1 MB. The limit is lifted for the payload.
  This counts bytes and parses nothing. Verify in M2 that age reads the header through such a reader as expected.
- *Why:* Without limits, one crafted file costs every identity about 10 ms per stanza and puts an unbounded header
  into memory.
- *Known limitation (accepted 2026-12-15):* age 0.13 re-parses the whole buffered header after every line, so
  parsing time grows with the square of the header size (Appendix A). A crafted header within the 9 MiB limit can
  keep one decryption busy for hours or days of CPU before the stanza count is checked, and files with many
  recipients open slowly (64 recipients: about 3.7 minutes on the developer PC). The limits stay as they are;
  THREAT_MODEL.md and the user documentation state the cost, and the user can stop the process. Revisit when age
  parses headers in linear time.

**Context (December 2026):**
- New theoretical quantum algorithms were published for structured (ring/module) lattice problems.
- Independent assessments say these are not a practical threat to standard ML-KEM parameters.
- The same work increased confidence in unstructured lattices. This is the rationale for choosing FrodoKEM.

### 2.1 How the verification notes in K2 were resolved

- **Stanza count:** age 0.13 passes the whole stanza list of a file to `age::Identity::unwrap_stanzas`. eonseal
  counts there, before any decapsulation, for its own identities and for the age identities of
  `--allow-foreign-decrypt` and `--allow-legacy-decrypt`. Tested by `k2_more_than_256_stanzas_in_file_is_format_error`
  and `k2_256_stanzas_in_file_are_accepted` (`crates/eonseal-core/tests/t14_limits.rs`).
- **Header byte limit:** age reads the header through eonseal's counting reader (after armor decoding); the
  limit is lifted once the header is parsed. Tested by `k2_header_over_9_mib_is_format_error` and
  `k2_header_under_9_mib_is_read`, and by unit tests in `crates/eonseal-core/src/limits.rs`.
- **Header parsing time:** measured in M1; see the known limitation in K2 above and
  [THREAT_MODEL.md](THREAT_MODEL.md).

## 3. Key files (INTENT.md K5)

### 3.1 Identity file (`.eonseal`)

The **identity plaintext** is 47,873 bytes: the version byte `0x01`, then four fields in this order, each written
as a 4-byte big-endian length followed by the key bytes.

| Field | Length | Notes |
|---|---|---|
| X25519 secret key | 32 B | |
| ML-KEM-1024 decapsulation key | 3,168 B | FIPS 203 layout |
| ML-KEM-1024 encapsulation key | 1,568 B | stored because a restored decapsulation key cannot return it |
| FrodoKEM-1344-SHAKE secret key | 43,088 B | |

Every length must equal the size in the table, and trailing bytes are rejected. The public keys of X25519 and
FrodoKEM are recomputed from the secret keys.

The identity plaintext is stored as an **ASCII-armored age file encrypted to the age scrypt (passphrase)
recipient**, with the work factor fixed at log N = 20 (about 1 GiB of memory and a few seconds). On load, files
that need a higher work factor are refused. The armored file is about 64 KB. Because it is a standard age file,
the official age tool can also open it (see [KEY_BACKUP.md](KEY_BACKUP.md)).

Passphrases are normalized to Unicode NFC before use. When a passphrase is set (`keygen`, `passwd`), it must have
at least 12 characters after normalization.

Every load runs consistency checks on the keys (INTENT.md K5): a test X25519 agreement, the FIPS 203 hash check of
the ML-KEM decapsulation key, a comparison of the embedded and the stored ML-KEM encapsulation key, and pairwise
encapsulation checks for ML-KEM and FrodoKEM. Any failure gives one key file error that does not say which check
failed.

On Unix, an identity file is read only if its mode allows no access to group or others (0600), and eonseal creates
identity directories with mode 0700. On Windows no such check exists yet (see [SECURITY.md](../SECURITY.md)).

### 3.2 Public key file (`.pub`)

The public key is `pk_X ‖ pk_M ‖ pk_F` (32 + 1,568 + 21,520 = 23,120 bytes), distributed as an armored text file:

```
-----BEGIN EONSEAL PUBLIC KEY-----
Version: 1
Fingerprint: xxxx xxxx xxxx xxxx xxxx xxxx xxxx xxxx
<base64 of the 23,120-byte key, 64 columns per line>
-----END EONSEAL PUBLIC KEY-----
```

- Lines end with LF; the parser also accepts CRLF.
- The two headers are exactly `Version: 1` and then `Fingerprint: …`, followed directly by the base64 lines with no
  blank line. The base64 uses the standard alphabet with padding.
- **Fingerprint:** the first 16 bytes of `SHA-256("eonseal.v1/fpr" ‖ pk)`, written as 32 lowercase hex digits in
  8 groups of 4 separated by single spaces. The parser recomputes it and rejects the file if it does not match the
  header.
- The parser also checks the exact length and runs a trial ML-KEM encapsulation, so a damaged key is refused when
  it is read, not when a file is encrypted.
- The fingerprint lets people compare a public key over a separate channel. It is never written into a stanza, so
  an encrypted file does not reveal which keys it was encrypted to.

## 4. Sizes

| Item | Size |
|---|---|
| `eonseal-h3-v1` stanza body | 23,328 B (about 31.8 KB of base64 in the header) |
| Header limit when reading | 256 stanzas and 9 MiB |
| Recipients per file when writing | at most 255 |
| Public key | 23,120 B (an armored file of about 31 KB) |
| Identity plaintext | 47,873 B (an armored identity file of about 64 KB) |
| Payload overhead | 16-byte nonce, plus 16 bytes per 64 KiB chunk |
