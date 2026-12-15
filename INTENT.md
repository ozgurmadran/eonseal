# INTENT.md — Quantum-Resistant Data Encryption Product

> This document is the **binding design intent** for the coding agent (Claude Code) and for human developers.
> Rules marked **MUST** and **MUST NOT** are not negotiable. If you hit a situation that would require
> deviating from one, stop coding, describe the situation in the PR description, and ask a human.

| | |
|---|---|
| Version | 0.8 |
| Date | 2026-12-15 |
| Status | **Approved** by the user on 2026-12-15. The §10 open decisions do not block M0–M4: each is either outside the MVP or followed as recommended there. Any change from now on is a new version with an Appendix B entry. v0.7 (K2 recipient limit, header parsing cost) was decided by the user on 2026-12-15. v0.8 (license, vulnerability reporting) was decided by the user on 2026-12-15. |
| Product name | `eonseal` (final; it appears in format labels and MUST NOT change after M1, see A5) |
| Language | Rust (Cargo workspace) |

### Decisions recorded in v0.8
- The project is open source under **MIT OR Apache-2.0** (D-5 decided, §6). Crates keep `publish = false` until a
  release decision; `cargo deny` now checks the project's own crates as well.
- Vulnerabilities are reported through GitHub private vulnerability reporting (SECURITY.md). Contribution rules
  for humans are in CONTRIBUTING.md; maintainer processes are in docs/MAINTAINING.md (§6). Decided by the user on
  2026-12-15 (Appendix B, items 29 and 30).

### Decisions recorded in v0.7
- age 0.13 adds one grease stanza to every header, so encryption now refuses more than **255** recipients; a file
  never has more than 256 stanzas (K2, §5, T14).
- age 0.13 parses a header in time that grows with the square of its size (measured, Appendix A). The
  256-stanza and 9 MiB limits stay as they are; the cost of a crafted header is a stated limitation (§2, K2).
  Decided by the user on 2026-12-15 (Appendix B, items 27 and 28).

### Decisions recorded in v0.6
- The design is approved (2026-12-15); coding may start with M0.
- Resolved Claude Code's third review and the format gaps listed in PLAN.md (Appendix B, items 10–26).
- Written in after earlier approval: extra checks on the ML-KEM decapsulation key at identity load (K5), and the
  error class of an X25519 `agree()` failure during decapsulation (K2).
- PLAN.md decisions D-1 to D-7 are now part of this document: the identity file encoding and armor and the public
  key armor and fingerprint text (K5), CLI exit codes (§5), license status (§6), and the T3 vector scope (§8).
- Identity files use the fixed scrypt work factor log N = 20. Passphrases are NFC-normalized and need at least
  12 characters (K5).
- Decryption processes at most 256 stanzas per file (K2). `passwd`, `--age-identity` and `--armor` are added to
  the CLI (§5).
- The default Windows identity location moves to `%LOCALAPPDATA%` (K5).

### Decisions recorded in v0.5
- Resolved Claude Code's second review (Appendix B, items 7–9).
- The identity file stores the ML-KEM encapsulation key as a fourth field and is checked for pairwise consistency
  on every load (K5).
- Version pinning is defined in two layers (K4).

### Decisions recorded in v0.4
- Resolved the pre-coding review by Claude Code; see Appendix B for each point and its resolution.
- Windows and Linux are both first-class platforms.
- The K4 dependency set was built and run together in a spike; see Appendix A.

### Decisions recorded in v0.3
- Product name: **eonseal** (*eon* + *seal*: data that stays sealed for decades). The name is part of the file
  format: recipient type `eonseal-h3-v1`, label `eonseal-h3`, and the domain separators `eonseal.v1/...`.

### Decisions recorded in v0.2
- Key encapsulation is based on **plain (unstructured) LWE**: **FrodoKEM-1344-SHAKE**
  (ISO/IEC 18033-2:2006/Amd 2:2026).
- The construction is a **triple hybrid**: **X25519 + ML-KEM-1024 + FrodoKEM-1344**. ML-KEM-1024 was chosen
  over ML-KEM-768 because it matches FrodoKEM-1344's security level (NIST level 5).
- The implementation language moved from Go to **Rust**. Rationale: Rust has ready-made libraries for an
  ISO-conformant FrodoKEM-1344, the age format, and ML-KEM. In Go we would have had to write our own FrodoKEM port.

---

## 1. Purpose

A Rust library and command-line tool that protects files and data blobs **at rest**. Confidentiality and
integrity hold against today's attackers and against future attackers who own a cryptographically relevant
quantum computer ("harvest now, decrypt later"). The goal is the most conservative construction for
**data that must stay secret for a long time**.

**Core principles**
1. **We do not invent cryptography.** Every component is a standardized algorithm that comes from an existing
   library validated against official test vectors.
2. **The security assumption carries as little structure as possible.** FrodoKEM relies on plain LWE, which has
   no algebraic structure. Any algorithm that solves plain LWE also solves Module-LWE (ML-KEM); the converse
   is not known to hold.
3. **In the hybrid, each component insures the others.** To open a file, an attacker must break **all three**:
   - X25519 → today's classical security
   - FrodoKEM-1344 → the unstructured lattice assumption
   - ML-KEM-1024 → a backup against a possible bug in the FrodoKEM implementation, and a FIPS-approved component
4. **We do not invent a file format.** The file format is age v1. We only add a new **recipient type
   (recipient stanza)** inside that format.

---

## 2. Threat model

### Protects against
- **Loss of confidentiality:** An attacker who obtains an encrypted file cannot read its contents, today or
  later with a quantum computer. This holds as long as **at least one** of the following stands:
  - the plain LWE assumption (FrodoKEM),
  - the Module-LWE assumption (ML-KEM),
  - X25519, as long as no quantum computer exists.
- **Undetected modification:** Every change to an encrypted file made by someone who is not one of its recipients
  is detected: bit flips, truncation, reordering chunks, modifying the header. Modified data is never delivered as
  valid plaintext (see K7). This is integrity, not authenticity; see "Sender identity" below for its limits.
- **Recipient linkability:** Stanzas carry no key identifier. Looking at an encrypted file does not reveal which
  public key it was encrypted to.

### Does not protect against (out of scope; must be stated plainly in user documentation)
- **Sender identity:** Anyone who knows a public key can encrypt a file to it (see A1). Two consequences follow:
  - An attacker can replace a whole file with a new, valid file encrypted to the same recipients. Nothing in the
    file shows that it was replaced.
  - In a file encrypted to several recipients, every recipient learns the file key. Any one of them can change
    the contents while keeping the other recipients' stanzas, and the other recipients cannot detect the change.
- **Key compromise:** If an identity and its passphrase are compromised, every file ever encrypted to it can be
  read, including old copies an attacker stored earlier. File encryption has no forward secrecy. `rekey` protects
  only the copy it rewrites, not copies made before.
- **Compromised endpoints:** Malware, memory dumps, or keyloggers on the machine that decrypts.
- **Side-channel attacks:** We rely on the constant-time implementations of the component libraries. Our own
  code does not branch or index on secret data.
- **Metadata:** The ciphertext size roughly reveals the plaintext size. The header size reveals the number of
  recipients (about 31.8 KB per `eonseal-h3-v1` stanza). File names and timestamps are not encrypted.
- **Key loss:** If a private key or its passphrase is lost, the data cannot be recovered. This is by design.
- **Availability:** A crafted file can keep `decrypt` busy for hours or more of CPU, because age 0.13 parses
  headers in quadratic time (K2). Nothing is decrypted or leaked, and the process can be stopped.

---

## 3. Binding design decisions

### K1 — File format and core: age v1 (the Rust `age` crate from the rage project)
- **MUST:**
  - The file format is `age-encryption.org/v1`.
  - Header parsing, the header MAC, the file key, and STREAM payload encryption come from the `age` crate.
  - The version is `=0.13.0`, pinned exactly, with `default-features = false, features = ["armor", "legacy-decrypt"]`.
    - In age 0.13, the `legacy-decrypt` feature compiles only the decryption side of the non-PQ recipients;
      this is what `--allow-legacy-decrypt` needs.
    - `age::ssh` additionally requires the `ssh` feature, which is **not** enabled. Legacy decryption therefore
      covers X25519 identities only; SSH identities are not supported.
    - Without `legacy`, `age::x25519::Recipient` and `age::ssh::Recipient` do not implement `age::Recipient`.
      Encrypting to them, or mixing them with ours, is impossible at compile time (see T7).
    - **MUST NOT** enable the `legacy` feature: it adds encryption to non-PQ recipients.
    - The scrypt (passphrase) recipient is always compiled; K5 needs it for identity files.
    - The `armor` feature serves the armored identity file (K5), armored output (`encrypt --armor`) and armored
      input (§5).
- **MUST:** The product's only own cryptography is the **recipient type** in K2. It is added by implementing the
  `age::Recipient` and `age::Identity` traits.
- **MUST NOT:** Design our own file format, header structure, or payload scheme.
- **Consequence:** The official `age`/`rage` tools can read the header of our files and list the recipient
  type. They cannot decrypt our recipient type until the plugin from M6 is installed.

### K2 — Recipient type: `eonseal-h3-v1` (X25519 + ML-KEM-1024 + FrodoKEM-1344-SHAKE)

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

### K3 — Payload encryption: age STREAM (informational; we do not reimplement it)
- The file key is random. The header is authenticated with HMAC-SHA256 under a key derived from it.
- The payload is encrypted as follows:
  - key: a payload key derived with HKDF-SHA256 from the file key and a random nonce
  - cipher: ChaCha20-Poly1305 in 64 KiB chunks
  - nonce: a counter plus a last-chunk flag (the STREAM construction)
- **Known imbalance (see A6):** In the age format, the file key is 128 bits. The KEM side is at NIST level 5, but
  in the Grover model the symmetric side stays at level 1 (equivalent to an AES-128 key search).
  - *Why we accept it:* The uncertainty lies in the lattice assumption, not in the cost of Grover's algorithm.
    Grover's algorithm runs sequentially and does not parallelize well in practice. HKDF with a random nonce also
    prevents batch (multi-target) searches.
  - This imbalance is documented explicitly in SECURITY.md.

### K4 — Language, toolchain and dependencies: Rust
- **MSRV ≥ 1.89.** The highest requirement in the dependency tree comes from `keccak` 0.2.3 and `ml-kem` 0.3.8,
  both pulled in by `age`. (`frodo-kem` 0.1.0 itself needs 1.85.)
- **Version pinning has two layers:**
  - **`=` pins in `Cargo.toml`** for the four security-critical crates: `age`, `age-core`, `aws-lc-rs`,
    `frodo-kem`. Upgrading any of them requires a human-reviewed source diff (the K9 policy applies to all four).
  - **Every other crate** uses a caret requirement in `Cargo.toml` and is pinned exactly by the committed
    `Cargo.lock`. Lockfile updates arrive as reviewed PRs and must pass `cargo deny` and `cargo audit`.
  - *Why not `=` everywhere:* `eonseal-core` is a library. `=` pins on common crates such as `zeroize` or `subtle`
    would cause version conflicts for anyone who depends on it.
- **Supported platforms:** Linux and Windows (x86_64) are first-class; macOS is best-effort. The CI matrix
  includes `ubuntu-latest` and `windows-latest`.

**Verified dependency set** (resolved and built together, see Appendix A):

| Crate | `Cargo.toml` requirement | Verified lockfile version | Features | Role | Audit status (per its own README) |
|---|---|---|---|---|---|
| `age` | `=0.13.0` | 0.13.0 | `default-features = false`, `armor`, `legacy-decrypt` | format, STREAM, scrypt | — |
| `age-core` | `=0.13.0` | 0.13.0 | | `Stanza`, `FileKey` types | — |
| `aws-lc-rs` | `=1.20.0` | 1.20.0 | default (non-FIPS) | X25519, ML-KEM-1024 | AWS-LC; FIPS mode is a separate feature (A4) |
| `frodo-kem` | `=0.1.0` | 0.1.0 | `default-features = false`, `frodo1344shake` | FrodoKEM-1344-SHAKE | Passes the official KATs (ISO conformance); **not independently audited** |
| `sha3` | `0.12` | 0.12.0 | | combiner | — |
| `hkdf` | `0.13` | 0.13.0 | | key wrapping | — |
| `sha2` | `0.11` | 0.11.3 | | key wrapping, fingerprint | — |
| `chacha20poly1305` | `0.11` | 0.11.0 | | key wrapping | — |
| `rand_core` | `0.10` | 0.10.1 | | randomness (K8) | — |
| `getrandom` | `0.4` | 0.4.4 | `sys_rng` | randomness (K8) | — |
| `zeroize` | `1.9` | 1.9.2 | | memory wiping | — |
| `secrecy` | `0.10` | 0.10.3 | | secret types | — |
| `subtle` | `2.6` | 2.6.1 | | constant-time comparison | — |

- There is a single `rand_core` (0.10) in the tree; there is no version conflict between the crates.
  `frodo-kem` uses `sha3` 0.11 internally while the rest of the tree uses 0.12; this duplicate is harmless.
- Building `aws-lc-rs` requires a C compiler and CMake. On Windows this means the MSVC Build Tools and CMake; NASM
  may also be required. Follow the `aws-lc-rs` platform requirements page and record the exact toolchain in the
  README. FIPS mode additionally requires a Go toolchain.

### K5 — Key files
- **Identity (private key) file:**
  - Contents (the identity plaintext): the version byte `0x01`, then four fields in this order, each written as a
    **u32 big-endian** length followed by the key bytes:

    | Field | Size | Source (verified, Appendix A) |
    |---|---|---|
    | X25519 secret key | 32 B | `AsBigEndian<Curve25519SeedBin>` export, `PrivateKey::from_private_key` import |
    | ML-KEM-1024 decapsulation key | 3,168 B | `DecapsulationKey::key_bytes()` / `DecapsulationKey::new` |
    | ML-KEM-1024 encapsulation key | 1,568 B | `EncapsulationKey::key_bytes()` / `EncapsulationKey::new` |
    | FrodoKEM-1344 secret key | 43,088 B | `DecryptionKey::value()` / `DecryptionKey::from_bytes` |

    47,873 bytes in total (1 + 4 × 4 + 32 + 3,168 + 1,568 + 43,088). Every length must equal the size in the
    table, and trailing bytes are rejected.
  - **Why the ML-KEM encapsulation key is stored separately:** A `DecapsulationKey` restored with
    `DecapsulationKey::new` cannot return its encapsulation key; `aws-lc-rs` documents this and the spike
    confirmed it. The X25519 public key is recomputed with `compute_public_key`, and the FrodoKEM public key with
    `Algorithm::encryption_key_from_decryption_key`.
  - The identity plaintext is stored as an **ASCII-armored age file** encrypted to the age scrypt recipient, so
    the official `age` tool can also open it. The file extension is `.eonseal`.
  - **MUST: scrypt work factor log N = 20** (about 1 GiB of memory and a few seconds per load). It is fixed, not
    calibrated to the machine. On load, the maximum accepted work factor is also fixed at 20, so a slower machine
    never refuses a file that eonseal wrote. Verify in M1 that age 0.13 exposes both settings (on the scrypt
    recipient and identity); if it does not, stop and ask.
  - Component keys are stored in full, not derived from a single seed. This avoids depending on the order in
    which the crates consume their internal RNG.
  - *Consequence for backups:* an identity of about 48 KB (about 64 KB armored) cannot be backed up on paper or in
    a single QR code. `docs/KEY_BACKUP.md` (M3) MUST tell users to keep several copies of the identity file on
    separate offline media, that every copy needs the passphrase, and that important files can also be encrypted
    to a second identity kept offline as a backup recipient.
- **MUST: consistency checks on every identity load.** An identity is rejected unless all of these hold:
  - the recomputed X25519 public key works in a test agreement;
  - the ML-KEM decapsulation key passes the FIPS 203 hash check. With the FIPS 203 layout
    `dk = dk_PKE[0..1536] ‖ ek[1536..3104] ‖ H(ek)[3104..3136] ‖ z[3136..3168]`, this means
    `SHA3-256(dk[1536..3104]) == dk[3104..3136]`;
  - the encapsulation key embedded in the decapsulation key, `dk[1536..3104]`, equals the stored encapsulation
    key byte for byte;
  - an encapsulation to the stored ML-KEM encapsulation key decapsulates to the same secret with the stored
    decapsulation key (pairwise check);
  - an encapsulation to the derived FrodoKEM public key decapsulates to the same secret (pairwise check).

  Any failure gives one key file error that does not say which component failed.

  *Why:* `aws-lc-rs` accepts **any** 3,168 bytes as an ML-KEM decapsulation key without validation; even all
  zeros were accepted (verified). Without these checks, a corrupted or mismatched identity would silently fail to
  decrypt instead of producing a clear error.
  - The implicit-rejection value `z` cannot be verified: a successful round trip never touches it. The
    authenticated, passphrase-encrypted identity file is what protects it; SECURITY.md states this.
- **Public key file:**
  - `pk_X ‖ pk_M ‖ pk_F` = 23,120 bytes. It is distributed as an armored text file, not as a Bech32 string:
    ```
    -----BEGIN EONSEAL PUBLIC KEY-----
    Version: 1
    Fingerprint: <first 16 bytes of SHA-256("eonseal.v1/fpr" ‖ pk), hex in groups of 4>
    <base64, 64 columns>
    -----END EONSEAL PUBLIC KEY-----
    ```
  - Armor rules: lines end with LF (the parser also accepts CRLF). The headers are exactly `Version: 1` and then
    `Fingerprint: …`, followed directly by the base64 lines with no blank line. The base64 uses the standard
    alphabet with padding, 64 columns per line.
  - Fingerprint text: 32 **lowercase** hex digits in 8 groups of 4, separated by single spaces. The parser
    recomputes the fingerprint and rejects the file if it does not match the header.
  - The fingerprint lets users verify a public key over a separate channel. It is not written into stanzas.
  - M6 will also need a Bech32 recipient string (`age1eonseal1…`, about 37 KB) and a plugin identity encoding for
    the official age tools. Both are defined in M6's own design and change neither K2 nor the file formats here.
- **MUST (Unix):** Identity files have mode 0600 and their directories mode 0700. An identity file with broader
  permissions is not read; an error is returned. The same check applies to age identity files given with
  `--age-identity` (§5).
- **Windows (MVP):** Unix modes do not exist. The default identity location is `%LOCALAPPDATA%\eonseal\`, inside
  the user profile, whose inherited ACL already limits access to the user. `%LOCALAPPDATA%` is used instead of
  `%APPDATA%` because `%APPDATA%` roams: in a domain with roaming profiles it is copied to file servers. The MVP
  does not check ACLs. This limitation is stated in SECURITY.md. An owner-only ACL check is tracked as A7.
- **MUST:** Passphrases are read from the TTY without echo.
- **MUST:** Every passphrase is normalized to Unicode **NFC** inside `eonseal-core` before it is used, on save and
  on load, so the same typed passphrase gives the same bytes on every system (macOS, for example, produces NFD).
  The normalized copy is held in a `SecretString`. Normalization uses the `unicode-normalization` crate, which is
  not cryptographic. The official `age` tool does not normalize: it opens an identity with a non-ASCII passphrase
  only if the passphrase is typed in NFC. The user documentation says so.
- **MUST:** When a passphrase is set (`keygen`, `passwd`, `Identity::save`), it is rejected if it is empty or has
  fewer than 12 characters, counted as Unicode scalar values after normalization. Loading does not apply this rule.
- **Deliberately not supported:** non-interactive passphrase input in the CLI (scripts, cron). There is no flag,
  environment variable, file or descriptor for passphrases. Automation uses the library API, which takes a
  `SecretString`. The README states this.
- **MUST NOT:** Log a private key or passphrase, include one in an error message, print one via `Debug`/`Display`
  (secret types get a hand-written `Debug` that hides their contents), or take one as a command-line argument or
  environment variable.

### K6 — Crypto agility
- **MUST:** Cryptographic code lives in the `eonseal-core` crate. The CLI depends on no crypto crate other than
  `eonseal-core`'s public API.
- **MUST:** The recipient type name carries a version (`eonseal-h3-v1`). If a component changes, a new type name is
  introduced; the old type stays supported for decryption only.
- **MUST:**
  - A `rekey` command exists: it decrypts a file and atomically re-encrypts it to a new set of recipients.
  - An `inspect` command exists: it shows the format version and which known recipient types the file contains,
    and reveals no secret information.
    - It uses `age::Decryptor::has_recipient_stanza_tag` against a fixed list of known tags: `eonseal-h3-v1`,
      `mlkem768x25519`, `X25519`, `scrypt`, `ssh-ed25519`, `ssh-rsa`, `mlkem768p256tagv2`.
    - age 0.13 offers no API to list every stanza or count them, so the MVP shows neither the count nor
      unknown types.
    - **MUST NOT:** Write our own header parser for this.

### K7 — Output integrity and error behaviour
- **MUST (decryption):** Output is first written to a temporary file in the same directory as the target.
  - The temporary file's name starts with `.eonseal-tmp-`. On Unix it is created with mode 0600, so the final
    output also has mode 0600.
  - Only if the whole stream verifies without error is the temporary file synced (`File::sync_all`) and then
    atomically moved to the target name (`std::fs::rename`).
  - On Unix, the parent directory is also synced after the rename. Windows cannot sync a directory, so this step
    is skipped there. Atomicity still holds on Windows: the target name never contains partial plaintext.
    Only durability after a power loss is weaker. This is documented in SECURITY.md.
  - On error, the temporary file is deleted and the exit code is non-zero.
  - If the process is killed or the power fails, the temporary file can remain and can hold **unverified, partial
    plaintext**. The target name is still never affected. SECURITY.md and the user documentation state this and
    tell users to delete leftover `.eonseal-tmp-*` files.
  - *Why:* STREAM verifies each chunk separately; in a truncated or modified file, the error only surfaces when the
    affected chunk is reached.
- **Decrypting to stdout:** This limitation is stated plainly in user documentation. On error, the exit code is
  non-zero.
- **MUST (encryption):** A file is not considered complete until the writer has been closed with `finish()` and
  its returned error checked. Encryption output is also written atomically.
- **MUST:** The CLI does not overwrite an existing output file unless `--force` is given.
- On errors the system fails closed. Users see the difference between "no matching key" and "file corrupted or
  modified". Internal details such as positions and offsets are shown only with `--verbose`.

### K8 — Randomness
- The code uses only the operating system RNG and `aws-lc-rs`'s own DRBG.
  - With `rand_core` 0.10, `OsRng` no longer exists. The OS RNG is `getrandom::SysRng` (`sys_rng` feature).
  - APIs that need an infallible `CryptoRng`, such as `frodo-kem`'s `generate_keypair` and
    `encapsulate_with_rng`, get it wrapped as `rand_core::UnwrapErr(SysRng)`. An OS RNG failure then panics,
    which is the only accepted panic, because no safe fallback exists.
- **MUST NOT:** Use `SmallRng`, `StdRng::seed_from_u64`, `fastrand`, or any other non-cryptographic or seeded RNG
  outside tests.
- FrodoKEM's deterministic `encapsulate(pk, msg, salt)` API is used in tests only.

### K9 — Policy for the unaudited dependency (`frodo-kem`)
- Its version is pinned exactly. Every version upgrade's source diff is reviewed by a human, and a `cargo vet`
  record is kept.
- The official FrodoKEM KAT vectors (`microsoft/PQCrypto-LWEKE`, FrodoKEM-1344-SHAKE) run in **our** CI, through
  the API we actually use.
- Differential testing (M4): a test-only crate builds the designers' C reference code (via `cc`). With random
  inputs, it checks that key generation, encapsulation and decapsulation outputs match byte for byte. This C code
  **does not** go into the production binary.
- The `frodo-kem` crate is explicitly included in the scope of the external audit (M5).
- Thanks to the triple hybrid, a bug in this crate cannot reduce confidentiality below the X25519 + ML-KEM-1024
  level. This holds on two conditions: the combiner is implemented correctly, and the bug does not break memory
  safety (the crate is safe Rust).

---

## 4. Cryptographic flow (summary)

```
ENCRYPTION
  file_key ← CSPRNG(16)                                   [age]
  per recipient: stanza "eonseal-h3-v1" ← K2 Encap + wrap    [eonseal-core]
  header ← "age-encryption.org/v1" ‖ stanzas ‖ HMAC        [age]
  body   ← STREAM[ChaCha20-Poly1305](HKDF(file_key, nonce)) [age]

DECRYPTION
  each identity × each eonseal-h3-v1 stanza: K2 Decap → file_key if the AEAD opens
  → header HMAC → per-chunk AEAD → last-chunk flag (truncation detection)   [age]
  → K7 atomic release                                                       [eonseal-core]
```

Sizes and costs (measured, see Appendix A):
- Header: about 31.8 KB per recipient (the base64 form of the 23,328-byte stanza body).
- Public key: 23,120 B.
- FrodoKEM-1344: about 10 ms per encapsulation and per decapsulation. ML-KEM and X25519 add well under 1 ms.
- Decryption tries every identity against every `eonseal-h3-v1` stanza, so its cost grows as
  identities × stanzas × ~10 ms, with at most 256 stanzas per file (K2). For file encryption these costs are
  negligible.
- Header parsing in age 0.13 grows with the square of the header size: about 0.06 s for one recipient, 3.5 s for
  8 and 3.7 minutes for 64 on the developer PC (Appendix A, K2).
- Loading an identity runs scrypt with log N = 20: about 1 GiB of memory and a few seconds (K5).

---

## 5. Scope — MVP

### CLI (the `eonseal` binary)
| Command | Behaviour |
|---|---|
| `eonseal keygen -o id.eonseal [--pub id.pub]` | Generates a triple-hybrid identity, saves it passphrase-encrypted (0600), and writes the public key file. |
| `eonseal pubkey -i id.eonseal` | Prints the public key file and its fingerprint. |
| `eonseal fingerprint id.pub` | Shows a public key's fingerprint. |
| `eonseal passwd -i id.eonseal` | Changes the identity's passphrase: loads it with the old passphrase (all K5 checks), asks for the new one twice (K5 passphrase rules), and saves it atomically (K7) to the same path. The key is never written in plaintext. |
| `eonseal encrypt -r id.pub [-r ...] [-a] [-o output] [input]` | Encrypts to one or more (at most 255) `eonseal-h3-v1` recipients. `-a`/`--armor` writes ASCII-armored output. Supports stdin/stdout. |
| `eonseal decrypt -i id.eonseal [-o output] [input]` | Decrypts atomically per K7. |
| `eonseal inspect file.age` | Shows the format version and which known recipient types the file contains (K6). |
| `eonseal rekey -i id.eonseal -r new.pub ... file.age` | Atomically re-encrypts a file to new recipients under a fresh file key. The output keeps the input's form (binary or armored). |

Rules for all commands:
- `decrypt`, `inspect` and `rekey` accept both binary and armored input; age's armored reader detects the form.
- `decrypt` and `rekey` take `--allow-foreign-decrypt` (age PQ stanzas) and `--allow-legacy-decrypt` (age X25519
  stanzas); each prints a warning (K2). The matching age identities are given with `--age-identity FILE`
  (repeatable): a plaintext age identity file in the format that `age-keygen` writes. The flag is valid only
  together with one of the two opt-in flags, and on Unix the K5 permission check applies to the file. It is parsed
  with age's own API (verify in M2 which one exists with the K1 features; if none does, stop and ask).
  **MUST NOT:** write our own parser for it.
- `--verbose` shows internal error details (K7); `--force` allows overwriting an existing output (K7).
- Exit codes:

  | Code | Meaning |
  |---|---|
  | 0 | Success |
  | 1 | I/O or internal error |
  | 2 | Usage error |
  | 3 | No matching key |
  | 4 | File corrupted or modified, including stanza format errors and the K2 resource limits |
  | 5 | Key file error: invalid identity or public key file, failed K5 checks, wrong passphrase, bad permissions |
  | 6 | Policy error: recipient mixing, a foreign or legacy stanza without opt-in, no recipients, more than 255 recipients |

### Library (`eonseal-core`)
```rust
pub struct Identity { /* opaque; zeroized on Drop */ }
pub struct Recipient { /* opaque */ }

impl Identity {
    pub fn generate() -> Result<Self, Error>;
    pub fn to_recipient(&self) -> Recipient;
    pub fn load(path: &Path, passphrase: SecretString) -> Result<Self, Error>;   // K5: NFC, all load checks
    pub fn save(&self, path: &Path, passphrase: SecretString) -> Result<(), Error>;   // K5: NFC, ≥ 12 chars, log N = 20
}
impl Recipient {
    pub fn parse_armored(s: &str) -> Result<Self, Error>;
    pub fn to_armored(&self) -> String;
    pub fn fingerprint(&self) -> String;
}
impl age::Recipient for Recipient { /* K2 Encap */ }
impl age::Identity  for Identity  { /* K2 Decap */ }

pub fn encrypt_file(input: &Path, output: &Path, rs: &[Recipient]) -> Result<(), Error>;   // atomic
pub fn decrypt_file(input: &Path, output: &Path, ids: &[Identity]) -> Result<(), Error>;   // atomic; never releases unverified data

/// Concrete writer type (not `impl Write`), so callers can call `finish()`.
/// Dropping it without `finish()` leaves a truncated file that will fail to decrypt.
pub struct EncryptWriter<W: Write> { /* wraps age::stream::StreamWriter<W> */ }
impl<W: Write> Write for EncryptWriter<W> { /* ... */ }
impl<W: Write> EncryptWriter<W> {
    pub fn finish(self) -> Result<W, Error>;   // writes the last chunk; MUST be called
}
pub fn encrypt_stream<W: Write>(w: W, rs: &[Recipient]) -> Result<EncryptWriter<W>, Error>;
pub fn decrypt_stream<R: Read>(r: R, ids: &[Identity]) -> Result<impl Read, Error>;        // K7 warning in rustdoc
```

### Out of scope for the MVP
GUI, server/service mode, network key distribution, signatures (A1), KMS/HSM (A2), age plugin (M6).

---

## 6. Repository layout

```
CLAUDE.md                    short pointer for the coding agent: "INTENT.md is binding; read it first"
.gitignore                   target/, *.eonseal (identity files) except under testdata/ (`!testdata/**`, throwaway
                             test keys only); never commit real keys
Cargo.toml                   workspace; [workspace.lints] definitions
crates/eonseal-core/         library: hybrid3 recipient/identity, key files, atomic IO
  src/hybrid3.rs             K2 (Encap/Decap, combiner, wrapping)
  src/keyfile.rs             K5
  src/fsutil.rs              K7
crates/eonseal-cli/          the `eonseal` binary (clap); uses only eonseal-core
crates/eonseal-difftest/     (M4) test-only; differential tests against the C reference FrodoKEM; publish = false
testdata/                    KAT files, frozen hybrid3 test vectors
docs/THREAT_MODEL.md
docs/FORMAT.md               reference to age v1, the eonseal-h3-v1 stanza specification (a verbatim copy of K2) and
                             the K5 key file formats
docs/KEY_BACKUP.md           identity backup guide (K5)
SECURITY.md                  disclosure process, known limitations (K3 imbalance, K9)
CONTRIBUTING.md              rules for human contributors (this document stays binding)
CHANGELOG.md                 changes that users can notice
docs/MAINTAINING.md          GitHub settings, triage, review, dependency updates, security reports
.github/                     CI workflows, issue and pull request templates, Dependabot configuration
LICENSE-MIT, LICENSE-APACHE  the project license
deny.toml                    cargo-deny: licenses, advisories, banned crates
INTENT.md                    this document
```

**License:** MIT OR Apache-2.0, decided by the user on 2026-12-15 (D-5, Appendix B item 29). Every crate has
`license = "MIT OR Apache-2.0"` and keeps `publish = false` until a release decision. `cargo deny` checks the
licenses of the project's own crates and of every dependency.

---

## 7. Implementation rules (for the agent)

1. `eonseal-core` and `eonseal-cli` contain `#![forbid(unsafe_code)]`.
2. In `eonseal-core`, these Clippy lints are at `deny` level: `unwrap_used`, `expect_used`, `panic`,
   `indexing_slicing`, `arithmetic_side_effects`. The library does not panic; it returns errors.
   The single accepted exception is an OS RNG failure inside `rand_core::UnwrapErr(SysRng)` (K8).
3. No cryptographic primitives are written. Only the crates in the K4 table are used; adding a new crypto crate
   requires human approval.
4. Every type that holds secret data implements `Zeroize` + `ZeroizeOnDrop` and uses a hand-written `Debug` that
   hides its contents. Passphrases are held in `secrecy::SecretString`.
5. Secret values are compared with `subtle::ConstantTimeEq`. No `if` or array index depends on secret data.
6. CI runs on every PR, on both `ubuntu-latest` and `windows-latest`: `cargo fmt --check`,
   `cargo clippy -- -D warnings`, `cargo test`, `cargo deny check`, `cargo audit`. Fuzzing and Miri run on Linux
   only, because `cargo fuzz` does not support Windows well.
7. Every MUST/MUST NOT rule has at least one test. The test name contains the rule number
   (e.g. `k2_rejects_mixing_with_age_pq`).
8. The combiner, stanza layout and labels in K2 are implemented **byte for byte** as written in this document.
   If they need to change, stop and ask; they are part of the file format and affect backward compatibility.
9. If you hit a requirement that contradicts this document, stop, write it in the PR description, and ask a human.
10. The project language is English: code, identifiers, comments, rustdoc, documentation, commit messages, PR
    descriptions, and CLI output and error messages are all written in English, regardless of the language used
    in prompts.

### 7.1 LWE and the agent's boundary
- All LWE and Module-LWE mathematics lives only inside `frodo-kem` and `aws-lc-rs`: matrix generation, noise
  sampling, encoding, and the FO transform. **Do not copy, modify, "improve", or reimplement that code.** If you
  find a bug in it, stop and report it to a human.
- Four things you need to know at the integration level:
  1. **Implicit rejection:** Decapsulation does not return an error on a wrong ciphertext; it returns a
     random-looking secret. So "decapsulation succeeded" verifies nothing. Verification happens only through the
     AEAD in K2.
  2. **Standard FrodoKEM, not eFrodo:** Recipient keys are long-lived and produce many ciphertexts. eFrodoKEM is
     only safe for a small number of ciphertexts per key.
  3. **Public key parsing:** Each component is parsed through its own crate's constructor.
     - `aws-lc-rs` performs FIPS 203's encapsulation key check (every coefficient < q) at `encapsulate()`, **not** at
       `EncapsulationKey::new` (verified: a key with an invalid coefficient was accepted by `new` and rejected by
       `encapsulate`).
     - `Recipient::parse_armored` therefore performs one trial encapsulation and discards the result, so that an
       invalid public key is rejected when it is loaded, not halfway through an encryption.
  4. **Shared secrets:** `ss_X`, `ss_M` and `ss_F` go only into the combiner. They are never logged, never compared
     with each other, and never used for any other purpose.

---

## 8. Tests and acceptance criteria

| # | Test | Expected |
|---|---|---|
| T1 | Round trip: 0 B, 1 B, 64 KiB−1, 64 KiB, 64 KiB+1, 10 MiB; > 4 GiB in the nightly test | Decrypted data is identical byte for byte. Memory use stays flat for large files (measured). |
| T2 | Format conformance: the official Go `age` v1.4 `age-inspect` tool (in CI) | Recognizes our file as age v1 and lists the `eonseal-h3-v1` recipient type. |
| T3 | Component vectors. FrodoKEM-1344-SHAKE: for all 100 official KAT vectors, `encryption_key_from_decryption_key(sk) == pk` and `decapsulate(sk, ct) == ss`. Replaying key generation and encapsulation would need the NIST AES-CTR DRBG, a new crypto component, so T10 covers them instead. ML-KEM-1024: the decapsulation cases (dk, c → k) of NIST ACVP `ML-KEM-encapDecap-FIPS203`, because `aws-lc-rs` has no deterministic encapsulation. X25519: the RFC 7748 vectors | All pass. |
| T4a | Combiner and wrap known-answer vectors: fixed inputs (`ss_*`, `ct_*`, `pk_*`, `file_key`) for the pure functions in K2 | Outputs match the frozen values byte for byte. |
| T4b | Frozen end-to-end vectors: a throwaway test identity and files encrypted to it, generated once and committed to `testdata/` (`aws-lc-rs` has no deterministic ML-KEM encapsulation, so they cannot be regenerated identically) | Every later version decrypts them to the expected plaintext (format stability). |
| T5 | Binding: a single bit flip in each of the stanza fields `ct_X`, `ct_M`, `ct_F`, `wrapped`, and in each component of the recipient's public key | Decapsulation yields "no match" or an error in every case. |
| T6 | Tampering and truncation: in the header, the HMAC, the nonce, the first and last byte of each chunk, the last chunk; truncation at chunk boundaries and mid-chunk | An error is returned and no target file is created. |
| T7 | Policy, three parts: (a) mixing an `eonseal-h3` recipient with a real age `mlkem768x25519` recipient; (b) mixing it with a test-only fake recipient that returns an empty label set, which is what non-PQ recipients return; (c) a CI check that `cargo tree -e features -i age` shows only `armor` and `legacy-decrypt`, never `legacy` | (a) and (b): encryption is refused. (c): the check passes. **MUST NOT** add `age` with the `legacy` feature under `[dev-dependencies]`: test builds would then differ from production builds. |
| T8 | Key files: mode other than 0600 (Unix; identity files and `--age-identity` files), wrong passphrase, empty passphrase, a passphrase shorter than 12 characters on save, broken armor, wrong length, trailing bytes, an identity whose component keys do not match (pairwise check, K5), an ML-KEM decapsulation key with a wrong `H(ek)` or with an embedded ek that differs from the stored one, a public key with an invalid ML-KEM coefficient (§7.1), a public key whose fingerprint header does not match | Rejected. A saved identity uses scrypt log N = 20. An identity saved with a passphrase in NFC opens when the same passphrase is entered in NFD. Passphrases are never taken from argv or environment variables. |
| T9 | Fuzzing (`cargo fuzz`): public key parser, identity file parser, hybrid3 stanza body | Short runs on PRs, long runs nightly; no panics. |
| T10 | Differential test (K9): `frodo-kem` against the C reference code, random inputs | Outputs match byte for byte. |
| T11 | `cargo deny`, `cargo audit`, `clippy -D warnings`, Miri (a subset of `eonseal-core` tests) | Clean. |
| T12 | `rekey`: success, and failure (wrong identity, corrupted input, interrupted write) | On success the new recipients open the file and the old identity no longer does. On failure the original file is byte-identical. |
| T13 | `inspect`: a file for each known tag (K6), binary and armored | Every tag present is reported; no secret information is shown. |
| T14 | Resource limits (K2): a header with 257 stanzas, a header over 9 MiB, encryption to 256 recipients | 257 stanzas: format error before any decapsulation. Over 9 MiB: format error. 256 recipients: encryption refused (255 recipients and age's grease stanza make 256 stanzas). |
| T15 | `passwd`: success, wrong old passphrase, a new passphrase that breaks the K5 rules, a failure during save | On success only the new passphrase opens the identity, and its keys are unchanged. On every failure the identity file is byte-identical. |

**Acceptance:** When T1–T9 and T11–T15 are green, a release gets the "beta" label. The "production" label
requires T10 and M5.

---

## 9. Milestones

| | Scope | Exit criteria |
|---|---|---|
| **M0** | `git init`, `.gitignore`, `CLAUDE.md`; workspace skeleton, lint settings, `deny.toml`, the K4 dependency set; CI matrix (Linux + Windows); confirm that `aws-lc-rs` builds on the developer's Windows machine and record the toolchain in the README | CI green on both platforms |
| **M1** | `hybrid3` (K2) and key files (K5) | T3, T4a, T4b, T5, T7, T8 |
| **M2** | Stream and file API, atomic IO (K7), the K2 resource limits, CLI: `keygen`, `pubkey`, `fingerprint`, `passwd`, `encrypt`, `decrypt` | T1, T2, T6, T14, T15 |
| **M3** | `inspect`, `rekey`, documentation (THREAT_MODEL, FORMAT, SECURITY, KEY_BACKUP) | T12, T13; documentation reviewed |
| **M4** | Fuzzing, differential testing, Miri, reproducible builds, release signing | T9, T10, T11 |
| **M5** | Independent security audit: `eonseal-core`, the K2 combiner, the `frodo-kem` crate | Findings closed → production release |
| **M6** | `age-plugin-eonseal` (`age-plugin` crate): lets the official age/rage tools open our files | Round-trip test with the official `age` tool |

---

## 10. Open decisions (require human approval; the agent does not decide these)

- **A1 — Sender authentication:** Is it needed? If so, the option consistent with the conservative design is
  **SLH-DSA** (FIPS 205), which relies only on hash functions. A separate design document is written for it.
- **A2 — Key management:** Enterprise KMS/HSM, the operating system's key store, or hardware tokens?
  Note: a FrodoKEM-1344 secret key is about 43 KB; most hardware tokens cannot store it.
- **A3 — retired.** The number is not reused, so references to A4–A7 stay valid.
- **A4 — Compliance requirements:** Is there an obligation such as FIPS 140-3, CNSA 2.0, Common Criteria,
  KVKK, or BDDK?
  - ML-KEM-1024 can be built in `aws-lc-rs`'s FIPS mode. The product as a whole would still not be FIPS
    compliant: ChaCha20-Poly1305, X25519 and FrodoKEM are not FIPS approved.
  - CNSA 2.0 requires AES-256.
  - A real compliance obligation requires a separate design.
- **A5 — Product name: DECIDED (2026-12-15): `eonseal`.** The name appears in the recipient type, the labels,
  and the domain separators, so it is part of the file format and MUST NOT change after M1. Remaining human
  checks before a public release: GitHub organization/repository name, domain name, and a trademark search
  (TÜRKPATENT, EUIPO, USPTO; class 9 software).
- **A6 — 128-bit file key:** Do we stay with the age format (recommendation: yes, for the reasons in K3)? Or, if
  there is a "level 5 everywhere" requirement, do we design a format v2 with a 256-bit file key? The second
  option breaks K1 and means writing our own format; it requires a separate decision and a separate audit.
- **A7 — Windows identity file protection:** Does a later release add an owner-only ACL check for identity files on
  Windows, the counterpart of the Unix 0600 check? This needs a Windows API crate; any `unsafe` stays inside that
  crate, not ours. Not required for the MVP (see K5).

---

## 11. Research track (separate repository; does not enter this product directly)

Research on new encryption algorithms **is not done in this repository**. Before a research algorithm can enter
the product, all of the following must hold:

1. Peer-reviewed publication, a complete specification, and a reference implementation.
2. Several years of public cryptanalysis with no known attack.
3. An independent audit of the implementation.
4. It enters only as an **additional component** of the existing hybrid, under a new recipient type version
   (for example `eonseal-h4-v1`). It is never used on its own.

---

## 12. References

- FrodoKEM (ISO/IEC 18033-2:2006/Amd 2:2026): https://frodokem.org/
- FrodoKEM official reference code and KATs: https://github.com/microsoft/PQCrypto-LWEKE
- `frodo-kem` crate: https://github.com/RustCrypto/KEMs/tree/master/frodo-kem
- `aws-lc-rs`: https://github.com/aws/aws-lc-rs
- NIST FIPS 203 (ML-KEM): https://doi.org/10.6028/NIST.FIPS.203
- age format: https://age-encryption.org/v1 · Rust implementation (rage / the `age` crate): https://github.com/str4d/rage
- `age-plugin` crate: https://crates.io/crates/age-plugin
- CFRG hybrid KEM frameworks: https://datatracker.ietf.org/doc/draft-irtf-cfrg-hybrid-kems/
- X-Wing (for comparison): https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/
- BSI TR-02102-1 (FrodoKEM recommendation): https://www.bsi.bund.de

---

## Appendix A — Verified facts (2026-12-15)

A throwaway spike built the K4 dependency set together and ran it. Environment: Linux x86_64, rustc 1.97.0,
release build, about 75 s for the first build. **Not yet verified on Windows** (M0 does that).

| Check | Result |
|---|---|
| Dependency resolution | `age` 0.13.0 + `age-core` 0.13.0 + `aws-lc-rs` 1.20.0 + `frodo-kem` 0.1.0 resolve and build together; a single `rand_core` 0.10.1 |
| Highest MSRV in the tree | 1.89 (`keccak` 0.2.3, `ml-kem` 0.3.8) |
| ML-KEM-1024 (`aws-lc-rs`) | encapsulation key 1,568 B, ciphertext 1,568 B, shared secret 32 B, `key_bytes()` of the decapsulation key 3,168 B; no deterministic encapsulation API |
| FrodoKEM-1344-SHAKE (`frodo-kem`) | public key 21,520 B, ciphertext 21,696 B, shared secret 32 B, secret key 43,088 B; key generation ~7 ms, encapsulation ~10 ms, decapsulation ~10 ms |
| OS RNG | `rand_core::UnwrapErr(getrandom::SysRng)` satisfies `frodo-kem`'s `CryptoRng` bound |
| age 0.13 with two custom 23,328-byte stanzas | encrypt/decrypt round trip of 300 KB succeeds; header and payload overhead 63,525 B in total |
| `Decryptor::has_recipient_stanza_tag` | returns `Some(true)` for `eonseal-h3-v1`, `Some(false)` for `mlkem768x25519` |
| Label policy | mixing a `{"eonseal-h3"}` recipient with an age `mlkem768x25519` recipient is refused by age with an "incompatible labels" error |
| age features | the `legacy-decrypt` feature exists in 0.13.0 and builds; `cargo tree -e features -i age` shows only `armor` and `legacy-decrypt`. In 0.13.0 source, the `age::Recipient` impls for `x25519::Recipient` and `ssh::Recipient` are behind `#[cfg(feature = "legacy")]`; `age::ssh` also needs the `ssh` feature |
| ML-KEM-1024 key restore | `DecapsulationKey::new` accepts the 3,168-byte `key_bytes()` output and decapsulates old ciphertexts correctly. A restored key's `encapsulation_key()` **fails**, so the encapsulation key (1,568 B) must be stored and restored with `EncapsulationKey::new`. Any 3,168 bytes are accepted, including all zeros; a 64-byte input is rejected. A pairwise test (restored ek → restored dk) succeeds, and with a mismatched dk it yields a different secret |
| ML-KEM-1024 public key check | an encapsulation key whose first coefficient is 4095 (≥ q) is **accepted** by `EncapsulationKey::new` and **rejected** by `encapsulate()` |
| X25519 key restore | 32-byte `as_be_bytes()` export → `from_private_key` import gives the same public key and the same shared secret |
| X25519 low-order point | `agreement::agree` with peer public key u = 0 returns an error |
| FrodoKEM-1344 key restore | `DecryptionKey::from_bytes` with 43,088 bytes works; `encryption_key_from_decryption_key` returns the original public key; old ciphertexts decapsulate correctly; a truncated key is rejected |
| age 0.13 grease stanza (M1) | every header without scrypt gets one extra stanza with a random `…-grease` tag (`HeaderV1::new`); n recipients give n + 1 stanzas |
| age 0.13 header parsing time (M1) | `Header::read_buffered` re-parses all buffered bytes after every line. Release build on the developer PC (Windows, 4 cores): eonseal headers with 1, 8, 16, 32 and 64 stanzas parse in 0.06 s, 3.5 s, 13.9 s, 55 s and 221 s; a crafted header of minimal stanzas (3 bytes per line) of 16, 32, 64 and 128 KiB takes 2.8 s, 9.2 s, 38 s and 168 s. Both grow with the square of the size. No later age release exists (2026-12-15) |

## Appendix B — Review log

Claude Code reviewed v0.3 before coding (2026-12-15). Resolutions in v0.4:

| # | Point raised | Resolution |
|---|---|---|
| 1 | `aws-lc-rs` has no deterministic ML-KEM encapsulation, so T4 cannot regenerate vectors | Confirmed. T4 split into T4a (KATs for the pure combiner/wrap functions, K2) and T4b (frozen end-to-end vectors, decrypt-only). |
| 2 | `encrypt_stream` returning `impl Write` cannot expose `finish()` | Confirmed. §5 now returns a concrete `EncryptWriter<W>` with `finish()`. |
| 3a | `default-features = false` may still compile X25519 | In age 0.13, `age::x25519` is gated behind `legacy-decrypt`. K1 now enables `legacy-decrypt` (decrypt-only, for `--allow-legacy-decrypt`) and forbids `legacy`. scrypt is always compiled and is needed. |
| 3b | No API to list stanza types for `inspect` | Confirmed: no listing or count. `inspect` uses `has_recipient_stanza_tag` with a fixed list of known tags (K6); no own header parser. |
| 3c | Does 0.13.x exist, and does it handle ~31 KB stanzas? | Verified: 0.13.0 exists; 23,328-byte stanza bodies round-trip (Appendix A). |
| 4 | Windows: no Unix modes, no directory fsync, C toolchain | Windows is now a first-class platform (K4, CI matrix). K5 defines the Windows MVP behaviour (A7 for ACLs); K7 skips the directory sync on Windows and documents it; M0 verifies the `aws-lc-rs` toolchain on Windows. |
| 5 | Version pins and `rand_core` compatibility | Verified: one `rand_core` 0.10 in the tree; MSRV 1.89 (reason corrected in K4). K8 corrected: `OsRng` no longer exists in `rand_core` 0.10; use `getrandom::SysRng`. |
| 6 | The folder is not a git repository | M0 now starts with `git init`, `.gitignore` and `CLAUDE.md`. |

Second review of v0.4 (2026-12-15). Resolutions in v0.5:

| # | Point raised | Resolution |
|---|---|---|
| 7 | T7 conflicts with K1: without `legacy`, X25519/SSH recipients cannot be built, so they cannot be mixed in a test | Confirmed. That impossibility is itself the guarantee. T7 now tests (a) real age PQ mixing, (b) a fake empty-label recipient, (c) a CI feature check. Adding `age` with `legacy` under `[dev-dependencies]` was rejected: with resolver 2 it would make `cargo test` builds differ from production builds. |
| 8 | K4 says exact pins everywhere, but the table lists partial versions | Confirmed. K4 now defines two layers: `=` pins for `age`, `age-core`, `aws-lc-rs`, `frodo-kem`, and lockfile pinning for everything else (`=` pins in a library would break downstream users). The table shows both the requirement and the verified lockfile version. |
| 9a | Key export/import not tested | Tested. This found a real gap: a restored ML-KEM decapsulation key cannot return its encapsulation key, and arbitrary bytes are accepted. K5 now stores the encapsulation key as a fourth field and requires a pairwise consistency check on load. X25519 and FrodoKEM round trips work. |
| 9b | `legacy-decrypt` feature existence and `age::ssh` coverage | Verified: the feature exists and builds; `age::ssh` also needs the `ssh` feature, which stays off, so legacy decryption covers X25519 only (K1). |
| — | Found while testing 9a | `aws-lc-rs` checks ML-KEM public keys at `encapsulate()`, not at parse time. §7.1 now requires a trial encapsulation in `Recipient::parse_armored`; T8 tests it. |

Third review of v0.5, together with the format gaps listed in PLAN.md §4 (2026-12-15). Approved by the user;
resolutions in v0.6:

| # | Point raised | Resolution |
|---|---|---|
| 10 | A successful ML-KEM round trip never touches `z`, and `aws-lc-rs` accepts any 3,168 bytes as a decapsulation key | K5: the FIPS 203 `H(ek)` check and a comparison of the embedded ek with the stored ek run on every load. `z` cannot be verified; SECURITY.md says the authenticated identity file protects it. |
| 11 | Error class of an X25519 `agree()` failure during Decap | K2: a format error, like a wrong body length, not "no match". |
| 12 | Format and UX gaps D-1 to D-7 (PLAN.md §4) | D-1 identity plaintext, D-2 armored scrypt identity file, D-3 public key armor and fingerprint text: K5. D-4 exit codes: §5. D-5 license status: §6. D-6 FrodoKEM KAT scope and D-7 ML-KEM ACVP vectors: T3. Item 14 amends D-2: a fixed work factor instead of age's default. |
| 13 | §2 claimed that every modification is detected, but age gives integrity, not authenticity | §2: whole-file replacement and changes by a co-recipient are not detected. Key compromise and the recipient count visible in the header size are stated. |
| 14 | The passphrase-protected identity file is the weakest link, and age's default work factor depends on the machine | K5: scrypt log N = 20, fixed on save and as the maximum on load. Passphrases shorter than 12 characters are rejected when set. |
| 15 | The same typed passphrase can give different bytes on different systems (non-ASCII, NFC versus NFD) | K5: NFC normalization in `eonseal-core` before every use. |
| 16 | No limit on stanzas or header size, although anyone can send a file | K2: at most 256 stanzas (format error), at most 256 recipients on encryption, a 9 MiB header read limit; T14. |
| 17 | No way to give age identities for `--allow-foreign-decrypt` and `--allow-legacy-decrypt` | §5: `--age-identity FILE`, only with an opt-in flag; K5 permission check; parsed by age's API. |
| 18 | A passphrase could not be changed without exposing the key | §5: `eonseal passwd` (M2); T15. |
| 19 | A crash can leave a temporary file with unverified partial plaintext, and its mode was unspecified | K7: `.eonseal-tmp-` name prefix, mode 0600 on Unix, documented for users. |
| 20 | `%APPDATA%` roams in domain environments | K5: the default Windows location is `%LOCALAPPDATA%\eonseal\`. |
| 21 | A 48 KB identity cannot be backed up on paper, and the backup guide had no requirements | K5: requirements for `docs/KEY_BACKUP.md`. |
| 22 | The CLI cannot read a passphrase non-interactively | K5: deliberately not supported; automation uses the library API. |
| 23 | `rekey` and `inspect` had no acceptance tests | §8: T12, T13; M3 exit criteria. |
| 24 | §10 skipped A3 | §10: A3 marked as retired. |
| 25 | M6 needs a Bech32 recipient string, which K5 does not define | K5: defined in M6's own design; K2 and the key file formats do not change. |
| 26 | The `armor` feature was enabled but the CLI had no armored output; overwriting an existing output was unspecified; the status line did not say what blocks the milestones | §5: `encrypt --armor` and armored input; K7: `--force`; header: status line. |

Found while building M1 (2026-12-15). Decided by the user; resolutions in v0.7:

| # | Point raised | Resolution |
|---|---|---|
| 27 | age 0.13 adds a grease stanza to every header, so 256 recipients make 257 stanzas, which the 256-stanza limit refuses (K2 required both) | K2: encryption refuses more than 255 recipients; §5 and T14 follow. The decryption limit stays at 256 stanzas of any type. |
| 28 | age 0.13 parses headers in quadratic time, so the K2 limits do not bound the cost of a crafted header (days of CPU at 9 MiB) | Limits kept (user decision). §2 lists availability as not protected, K2 records the known limitation, Appendix A the measurements. Considered and not chosen: lower limits with a newline count in the counting reader, a patched age fork, pausing M2 until age is fixed. |

Decided by the user when preparing the open-source release (2026-12-15); resolutions in v0.8:

| # | Point raised | Resolution |
|---|---|---|
| 29 | The project had no license (D-5), so it could not be published as open source | §6: MIT OR Apache-2.0 for every crate; LICENSE-MIT and LICENSE-APACHE; `cargo deny` checks the project's own crates too. `publish = false` stays until a release decision. |
| 30 | SECURITY.md had no disclosure contact (PLAN.md §11), and outside contributors had no rules | SECURITY.md: GitHub private vulnerability reporting, with response times and coordinated disclosure. CONTRIBUTING.md, CHANGELOG.md, docs/MAINTAINING.md, issue and pull request templates, and Dependabot (pinned K4 crates excluded) are added (§6). |
