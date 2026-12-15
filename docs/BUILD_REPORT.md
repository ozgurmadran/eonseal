# Build report (PLAN.md §12)

The pass covered PLAN.md phases P0 to P5 (milestones M0 to M4, M4 only in part). It ran on the developer PC
(Windows 10, 4 cores) on 2026-12-15. Each milestone is on its own branch, and each branch starts from the
previous one:

`main` → `m0-skeleton` → `m1-hybrid3` → `m2-stream-cli` → `m3-inspect-rekey-docs` → `m4-fuzz-difftest` → `oss-readiness`

Nothing was merged (PLAN.md §2). The public repository starts from a single commit that holds the final state of
this pass and of the open-source preparation after it. The milestone branches and the commit hashes in this
report belong to the development history before publication, which is not part of the public repository.

## 1. Phases and gate results

`G-std` means: `cargo fmt --all --check`, `cargo clippy --workspace --all-targets -- -D warnings`,
`cargo test --workspace`, `cargo deny check`, `cargo audit`, and the T7(c) age-features script. Every gate below
was run locally on Windows.

| Phase | Commit | Gate result |
|---|---|---|
| P0: repository, documents | `8a077cc` (main) | Documents committed; D-1 to D-7 approved. |
| P1 / M0: workspace, CI configuration, deny/audit, test vectors | `d6541ad` | Gate P1 passed: `aws-lc-rs` builds on Windows (MSVC, CMake, NASM); G-std green with the skeleton; test vectors in `testdata/` with SHA-256 in `SOURCES.md`. |
| P2 / M1: hybrid3 recipient, identity, key files | `5d535b4` | Gate P2 passed: 45 unit and 15 integration tests (T3, T4a, T4b, T5, T7a/b, T8, K8 scan, T14 stanza limit); deny `advisories ok, bans ok, licenses ok, sources ok`; audit exit 0; T7(c) passed. |
| Stop and decision | `2d2b641` | Stop condition: the K2 limits conflicted with age's grease stanza and quadratic header parsing (§2). The user decided: INTENT.md v0.7, PLAN.md v1.2. |
| P3 / M2: stream and file API, policy, limits, CLI | `e24114a` | Gate P3 passed: 115 tests including the CLI round trip (keygen → encrypt as a file and through stdin/stdout → decrypt → identical bytes); a truncated file gives exit 4 and no output; a file for another key gives exit 3. |
| P4 / M3: inspect, rekey, documentation | `40081cc` | Gate P4 passed: G-std (CLI 23 tests, core 53 unit tests, 53 integration tests and 4 ignored nightly tests); every CLI command has tests; the only TODO in the docs is the §11 disclosure contact. |
| P5 / M4 (partial): fuzzing, Miri, differential test | `c87fb50` | Gate P5: fuzz targets build (see §4); T10 passed **1,000 of 1,000** random cases (seed `e7a8cdc9c99de89e`, 163 s); G-std green (§1.1). |
| Open-source preparation (after the pass) | `c56f3ba` (`oss-readiness`) | License MIT OR Apache-2.0 (INTENT.md v0.8, PLAN.md v1.3); SECURITY.md reporting through GitHub; CONTRIBUTING.md, CHANGELOG.md, docs/MAINTAINING.md, issue and pull request templates, Dependabot. G-std green, with `cargo deny` now also checking our own crates. |

### 1.1 Final G-std (branch `m4-fuzz-difftest`)

| Check | Result |
|---|---|
| `cargo fmt --all --check` (and in `fuzz/`) | clean |
| `cargo clippy --workspace --all-targets -- -D warnings` | clean |
| `cargo clippy -p eonseal-core --features fuzzing --all-targets -- -D warnings` | clean |
| `cargo test --workspace` | all pass: CLI 23 + 1 unit; core 53 unit; core integration fr9 8, k5 7, k8 1, t12 6, t13 5, t14 5 (+1 ignored), t1 3 (+2 ignored), t3 3, t4b 1 (+1 ignored), t6 11, t7 3; difftest T10 2 |
| T10 in that run | 1,000 of 1,000 cases match (seed `51385e7127ee4e18`, 149 s), a second seed after the one in the table above |
| `cargo deny check` | `advisories ok, bans ok, licenses ok, sources ok` |
| `cargo audit` | exit 0 (185 crates scanned) |
| T7(c) `scripts/check-age-features.sh` | `age features: armor legacy-decrypt`, passed |
| `Cargo.lock` | only `eonseal-difftest`'s dependency list changed (`cc`, and as dev-dependencies `frodo-kem`, `getrandom`, `rand_core`); no new package or version |
| `fuzz/`: `cargo check --bins`, `cargo clippy --bins -- -D warnings` | clean (linking needs Linux, §4) |

## 2. Stop conditions

One stop condition was reached (PLAN.md §0.3 #1 and #2) during P2:
- age 0.13 adds one random grease stanza to every header, so 256 recipients would produce 257 stanzas, which the
  256-stanza limit refuses.
- age 0.13 parses a header in time that grows with the square of its size. Measured in release: 8 recipients
  3.5 s, 64 recipients 221 s; a hostile 128 KiB header 168 s.

The user decided (2026-12-15): keep the 256-stanza and 9 MiB limits, refuse more than 255 recipients when
encrypting, and document the cost. This was recorded in INTENT.md v0.7 (Appendix B, items 27 and 28), PLAN.md
v1.2 and memory record M-0011.

T10 found no mismatch between `frodo-kem` and the C reference code.

## 3. Deviations from INTENT.md and PLAN.md

Each item was either approved by the user or stays within what INTENT.md allows. None changes the byte format.

| # | Deviation | Status |
|---|---|---|
| 1 | No `tempfile` (it pulls in `fastrand`, which `deny.toml` bans under K8). K7 atomic output uses our own `std::fs` code (`fsutil.rs`), which follows PLAN §5.7 step by step. | User approved (M-0008) |
| 2 | `deny.toml` ignores RUSTSEC-2026-0374 (`basic-toml` unmaintained, build-time only via age's proc macros). | User approved (M-0008) |
| 3 | INTENT v0.7 / PLAN v1.2: at most 255 recipients; the header-parse cost is a documented limitation. | User decided (§2) |
| 4 | Extra test data beyond D-7: the NIST ACVP ML-KEM-1024 `decapsulationKeyCheck` and `encapsulationKeyCheck` groups, which cross-check the K5 hash check and the §7.1 trial encapsulation. | Within INTENT |
| 5 | `serde_json` is a dev-dependency of `eonseal-core`; it reads the ACVP JSON files. It is not cryptographic. | Not in the PLAN §3.2 table |
| 6 | Dependencies are built with `opt-level = 3` in the dev and test profiles (scrypt at log N = 20 and FrodoKEM are unusably slow otherwise). `eonseal-difftest` is optimized too, because `frodo-kem`'s generic code and the C reference code are compiled in that crate. Our other crates keep the dev profile. | Build setting |
| 7 | `eonseal-cli` has a library target (`run(args, Env)`), so the tests can inject the passphrase prompt and stdio; `main.rs` only wires up the terminal. It also depends on `secrecy` (the `SecretString` type that `eonseal-core`'s API uses, not a crypto crate); PLAN §3.1 lists only `eonseal-core`, `clap` and `rpassword`. | Within K6 |
| 8 | Public API beyond PLAN §3.5: `Recipient::load`/`save`, `OutputFormat`, `encrypt_stream_as`, `encrypt_to_writer`, `decrypt_to_writer`, `encrypt_to_file`, `decrypt_to_file`, `decrypt_file_with_policy`, `decrypt_stream_with`, `DecryptOptions`, `DecryptPolicy`, `ForeignIdentity`, `Overwrite`, `TEMP_PREFIX`, `rekey_file_with`, `InspectReport`, the public `consts` module (including `ARMOR_BEGIN`, `KNOWN_TAGS`, `MAX_RECIPIENTS`), and the hidden `fuzzing` module behind its feature. | Additive |
| 9 | Extra modules: `errmap.rs` (age errors → K7 classes), `limits.rs` (K2 header byte limit), `secret.rs`; CLI `cli.rs`, `paths.rs`, `commands/keys.rs`. | Structure only |
| 10 | Foreign age test files (FR-9) are C2SP age test-kit vectors copied from the `age` 0.13.0 crate (`testdata/foreign/`), because this build cannot encrypt to age X25519 and fetching another tool was not allowed. | Within INTENT |
| 11 | CLI details that INTENT §5 leaves open (memory M-0013): default identity path on `pubkey`, `passwd`, `decrypt` and `rekey`; `inspect` also reads stdin; usage, recipient and existence checks before any passphrase prompt; binary output to a terminal refused with exit 2. | Within INTENT |
| 12 | T12's "interrupted write" is tested two ways: a modified or truncated last chunk, so the error comes after part of the output was written, and a final replace that fails (Windows: read-only file; Unix: read-only directory). Killing the process is not simulated. | Test design |
| 13 | Miri: besides the tests that reach the `aws-lc-rs` FFI, tests that need file permissions or slow age key generation are also ignored under Miri. The CI job sets `MIRIFLAGS=-Zmiri-disable-isolation` so the KAT tests can read `testdata/`. 22 of 54 unit tests run under Miri. | Test design |
| 14 | `fuzz/` has its own `Cargo.lock`: the main lockfile plus `libfuzzer-sys` 0.4.13 and `arbitrary` 1.5.0, with no other version differences. | Build setting |
| 15 | T10 uses the designers' plain reference implementation (`_REFERENCE_`, `frodo_macrify_reference.c`) with SHAKE-128 for A, and our own `randombytes()`. Each case compares key generation (pk, sk), `encryption_key_from_decryption_key`, encapsulation (ct, ss), decapsulation and implicit rejection of a one-bit-modified ciphertext. It runs 1,000 cases in every `cargo test` (about 2.7 minutes on 4 cores); `EONSEAL_DIFFTEST_CASES` and `EONSEAL_DIFFTEST_SEED` change or replay the run. | Test design |

## 4. What could not be done on this machine

- **Fuzzing runs.** The three targets (`pubkey_armor`, `identity_plaintext`, `stanza_body`) compile on Windows
  (`cargo check` in `fuzz/`). They cannot be linked here: `libfuzzer-sys` does not build libFuzzer with MSVC. The
  60-second runs are the CI job `fuzz-short`, and the 30-minute runs are the nightly `fuzz-long` (Linux).
- **Miri.** Linux only (PLAN §2). The tests are marked, but the CI job has not run yet.
- **Interactive checks of the real binary.** `rpassword` reads the Windows console, not stdin, so the agent shell
  cannot drive `keygen`, `pubkey`, `passwd`, `decrypt` or `rekey` through the binary (M-0012). The CLI tests call
  `eonseal_cli::run` with an injected prompt instead. The binary was smoke-tested with `fingerprint`, `encrypt`
  and `--version`.
- **T2** (official Go `age-inspect`) and the nightly T1 > 4 GiB RSS check exist as CI jobs only.

## 5. API facts that differed from the plan

These are also stored as memory records (M-0006, M-0007, M-0011, M-0012).
- age 0.13 adds a grease stanza to every header that is not a passphrase header (n recipients → n + 1 stanzas).
- age 0.13 re-parses the buffered header after every line (quadratic time).
- age's armored writer uses the platform's line endings (CRLF on Windows). `ArmoredReader::new` wraps its input in
  a `BufReader` itself. Armor detection (`is_armored`) is private: eonseal checks the same 34-byte prefix for
  `rekey`.
- `Decryptor::has_recipient_stanza_tag` returns `Option<bool>` (`None` for an unknown header version).
- Without age's `legacy` feature, `x25519::Recipient` cannot encrypt, and `tagpq::Recipient` has no key
  generation. Tests build these stanza types with a test-only recipient or use the C2SP test-kit files.
- `tempfile` depends on `fastrand`, which K8 bans (§3 item 1).
- `frodo-kem` and `age` code is generic, so it is compiled in the calling crate at that crate's opt-level. Debug
  tests are slow, and performance must be measured with `--release`.
- `rpassword` 7.5 reads the Windows console directly (§4).
- `libfuzzer-sys` cannot link fuzz targets with MSVC; on Windows the targets can only be build-checked.

## 6. Left for humans (PLAN.md §11, with additions)

- ~~Create the public GitHub repository.~~ Done 2026-12-15. Still open: see CI green on Linux and Windows. The
  first CI run is also the first real run of the Miri, `fuzz-short`, T2 `age-inspect`, MSRV and nightly jobs.
- ~~The project license (D-5) and the SECURITY.md disclosure contact.~~ Done (INTENT.md v0.8). After the first push,
  apply the repository settings in docs/MAINTAINING.md §1: private vulnerability reporting, rules for `main`,
  labels.
- Reproducible builds and release signing (M4).
- `cargo vet` setup and the human review of the `frodo-kem` source (K9).
- The external audit (M5), the age plugin (M6), and open decisions A1, A2, A4, A6 and A7.
- The trademark and naming checks in A5.
- **New:** an interactive check of the real binary in a terminal: `keygen` → `encrypt` → `decrypt` → `passwd` →
  `rekey` → `inspect` (§4).
- **New:** decide whether T10 keeps running 1,000 cases on every push (about 3 minutes) or moves part of them to
  the nightly workflow.
- **New:** when `age` is upgraded, re-measure header parsing (INTENT.md K2) and re-check memory record M-0006.
