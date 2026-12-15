# Security policy

eonseal is **pre-release software and has not been audited**. Do not rely on it for real data before the
external audit (milestone M5 in [INTENT.md](INTENT.md)).

## Reporting a vulnerability

Report vulnerabilities **privately** through GitHub: open the repository's **Security** tab and choose
**Report a vulnerability**. Only the maintainers can see the report. Do not open a public issue, pull request or
discussion for a vulnerability, and do not mention it in one.

Please include:

- the affected commit or version, and your platform;
- what an attacker can achieve, and under which conditions;
- steps to reproduce it, or a test file. Use throwaway keys only. Never send a real identity file, private key,
  passphrase or decrypted data.

What happens next:

1. A maintainer confirms receipt within 7 days.
2. We assess the report and tell you whether we accept it. We agree a disclosure date with you. By default this
   is 90 days after the report, or earlier once a fix is released.
3. The fix is prepared in the private advisory (GitHub's temporary private fork) and released. Then the advisory
   is published, with a CVE where it applies, and with credit to you unless you prefer to stay anonymous.

If the problem lies in a dependency, it must also be reported to that project. We do this together with you:
[age](https://github.com/str4d/rage), [aws-lc-rs](https://github.com/aws/aws-lc-rs) and
[frodo-kem](https://github.com/RustCrypto/KEMs) each have their own security policy.

### Supported versions

eonseal has no release yet. Fixes go to the `main` branch only.

## Scope

- [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md): what eonseal protects against and what it does not.
- [docs/FORMAT.md](docs/FORMAT.md): the file and key formats.
- [docs/KEY_BACKUP.md](docs/KEY_BACKUP.md): how not to lose access to your data.

## Known limitations

### 128-bit file key (INTENT.md K3, open decision A6)

eonseal uses the age v1 format unchanged, and age's file key is 128 bits. The key encapsulation side is at NIST
security level 5 (ML-KEM-1024, FrodoKEM-1344), but against Grover's quantum search algorithm the symmetric side
stays at level 1, equivalent to an AES-128 key search.

We accept this because the real uncertainty for long-term secrets lies in the lattice assumptions, not in the
cost of Grover's algorithm: Grover's search runs sequentially and does not parallelize well in practice, and
age derives each payload key with HKDF from the file key and a random nonce, which prevents multi-target
searches across files. A "level 5 everywhere" requirement would need a new file format with a 256-bit file key;
that is a separate decision (A6) with its own audit.

### `frodo-kem` has not been independently audited (INTENT.md K9)

The FrodoKEM-1344-SHAKE implementation comes from the RustCrypto `frodo-kem` crate 0.1.0. It passes the official
known-answer tests but has not been independently audited. The policy for it:

- The version is pinned exactly (`=0.1.0`); every upgrade needs a human review of the source diff and a
  `cargo vet` record. The same applies to the other pinned crates: `age`, `age-core` and `aws-lc-rs`.
- The official FrodoKEM-1344-SHAKE known-answer vectors from `microsoft/PQCrypto-LWEKE` run in eonseal's tests,
  through the API eonseal uses.
- Differential testing against the designers' C reference code (milestone M4) and the external audit (M5)
  include this crate.
- Because of the triple hybrid, a bug in `frodo-kem` cannot reduce confidentiality below the X25519 +
  ML-KEM-1024 level, as long as the combiner is correct and the bug does not break memory safety (the crate is
  safe Rust).

### The ML-KEM implicit-rejection value `z` cannot be verified (INTENT.md K5)

Every identity load checks the keys for consistency, including pairwise encapsulation round trips. The ML-KEM
decapsulation key also contains `z`, the value used for implicit rejection of invalid ciphertexts. A successful
round trip never touches `z`, so no check can detect a damaged `z`. What protects it is the identity file
itself: it is encrypted and authenticated with the passphrase, so a change to it is detected when the file is
opened.

### Windows: no ACL check on identity files (INTENT.md K5, open decision A7)

On Unix, eonseal refuses an identity file that group or others can access (mode 0600 is required) and creates
identity directories with mode 0700. Windows has no such modes, and eonseal does not check ACLs yet. The default
identity location is `%LOCALAPPDATA%\eonseal\`, inside the user profile, whose inherited ACL normally limits access
to the user. (`%APPDATA%` is not used because it roams to file servers in domains with roaming profiles.) If you
store an identity elsewhere on Windows, check that folder's permissions yourself.

### Windows: no directory sync after writing (INTENT.md K7)

eonseal writes output to a temporary file, syncs it to disk, and then renames it to the target name. On Unix it
also syncs the parent directory so the rename survives a power loss. Windows cannot sync a directory, so that
step is skipped there. Atomicity still holds on Windows: the target name never holds partial output. Only
durability right after a power loss is weaker: the rename itself may be lost.

### Decrypting to standard output (INTENT.md K7)

`eonseal decrypt` without `-o` writes plaintext to standard output as it verifies it, chunk by chunk. If the file
was modified or truncated, the error appears only when the damaged chunk is reached, and earlier output has
already been written. eonseal prints a warning and exits with a non-zero status. Treat standard output as valid
only when eonseal exits with status 0, or use `-o FILE`, which releases output only after the whole file
verified. The same holds for library callers of `decrypt_stream`.

### Leftover `.eonseal-tmp-*` files (INTENT.md K7)

If eonseal is killed or the power fails while it writes a file, a temporary file whose name starts with
`.eonseal-tmp-` can remain in the target's directory. After an interrupted `decrypt` or `rekey`, it can hold
**unverified, partial plaintext**. The target file is never affected. Delete such files. On Unix they are created
with mode 0600.

### Slow header parsing (INTENT.md K2, §2 "Availability")

age 0.13 re-parses the buffered header after every line, so parsing time grows with the square of the header
size. eonseal limits headers to 256 stanzas and 9 MiB, but a crafted header within those limits can keep
`decrypt`, `inspect` or `rekey` busy for hours or longer. Nothing is decrypted or leaked, and the process can be
stopped. Files with many recipients are also slow to open (64 recipients: about 3.7 minutes on the developer
PC). This will be revisited when age parses headers in linear time.

### Dependency advisory RUSTSEC-2026-0374 (accepted)

`cargo deny` reports `basic-toml` as unmaintained (RUSTSEC-2026-0374; unmaintained, not a vulnerability). It
comes in through the pinned `age` 0.13.0 (via its localization crates) and runs only inside procedural macros at
compile time; it is not linked into eonseal. No upgrade exists under the `age = "=0.13.0"` pin. The exception was
approved by a human on 2026-12-15 and is recorded with its reason in `deny.toml`. It is revisited whenever `age` is
upgraded.

### No sender authentication, no forward secrecy

See [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md): anyone with a public key can create a valid file for it, any
recipient of a multi-recipient file can change it undetectably for the others, and a compromised identity opens
every file ever encrypted to it.

## Supply chain

- The four security-critical crates (`age`, `age-core`, `aws-lc-rs`, `frodo-kem`) are pinned exactly in
  `Cargo.toml`; every other crate is pinned by the committed `Cargo.lock`.
- Every change runs `cargo deny check` (advisories, licenses, sources and banned crates) and
  `cargo audit`. Vulnerabilities are always denied; unmaintained and unsound crates are denied unless a human
  approved an exception with a written reason.
- The `age` crate is built without its `legacy` feature, so eonseal cannot encrypt to non-post-quantum
  recipients at all (checked in the test suite).
- `eonseal-core` and `eonseal-cli` contain no `unsafe` code.
