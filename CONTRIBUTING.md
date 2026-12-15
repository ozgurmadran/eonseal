# Contributing to eonseal

Thank you for your interest in eonseal. People will trust this software with secrets that must stay safe for
decades. For that reason, changes follow stricter rules than in most projects. Please read this page before you
open an issue or a pull request.

- **Found a vulnerability?** Do not open an issue or a pull request. Follow [SECURITY.md](SECURITY.md).
- **Question, bug or idea?** Open an issue with one of the templates.
- **Want to write code?** For anything larger than a small fix, open an issue first and agree on the approach
  there, before you write the code.

## The design is binding

[INTENT.md](INTENT.md) is the binding design document. Its **MUST** and **MUST NOT** rules apply to every change,
whoever makes it. If your change would need to break one of these rules, open an issue and explain why. A
maintainer decides. An accepted design change becomes a new INTENT.md version with an entry in its Appendix B.

We do not accept:

- **Format changes.** The `eonseal-h3-v1` stanza, its combiner and its labels (INTENT.md K2) are frozen byte for
  byte. Any change means a new recipient type and a new design review. The test vectors in `testdata/t4a` and
  `testdata/t4b` must not change.
- **Your own cryptography, or new cryptographic dependencies.** eonseal writes no cryptographic primitives and uses
  only the crates in the INTENT.md K4 table. Code from `frodo-kem` or `aws-lc-rs` is never copied, modified or
  reimplemented (INTENT.md §7.1). If you find a bug in one of them, report it to us and to that project.
- **`unsafe` code** in `eonseal-core` or `eonseal-cli`.
- **Weaker checks.** A test, lint, limit or CI check is never weakened to make a change pass.
- **Secrets in the wrong place.** Never log or print a secret, and never put one in an error message. Never read a
  passphrase from a command-line argument, an environment variable or a file (INTENT.md K5).
- **Upgrades of pinned crates without review.** Upgrades of `age`, `age-core`, `aws-lc-rs` and `frodo-kem` need a
  review of the source diff and a `cargo vet` record (INTENT.md K4, K9). Maintainers do these upgrades.

## Setting up

See [Building](README.md#building) in the README. The Rust version comes from `rust-toolchain.toml`.
`aws-lc-rs` needs a C compiler and CMake on every platform, and NASM on Windows. The differential test crate
(`eonseal-difftest`) also compiles C code. For the full checks, install `cargo-deny` and `cargo-audit`:

```sh
cargo install --locked cargo-deny cargo-audit
```

Fuzzing and Miri need a nightly toolchain and run on Linux only; CI runs them for you.

## Making a change

1. Fork the repository and create a branch from `main` with a short name, such as `fix-armor-crlf`.
2. Keep each pull request to one topic.
3. **Tests.** Every behaviour change comes with a test, and every bug fix with a test that fails without the fix.
   Tests of an INTENT.md rule have the rule's number in their name (for example
   `k2_rejects_mixing_with_age_pq`, INTENT.md §7 rule 7).
4. **Code rules** (INTENT.md §7):
   - In `eonseal-core`, `unwrap`, `expect`, `panic`, unchecked indexing and unchecked arithmetic are denied.
     Return an error instead.
   - Types that hold secrets implement `Zeroize` and `ZeroizeOnDrop`. They have a hand-written `Debug` that hides
     their contents, never a derived one.
   - Secrets are compared in constant time (`subtle`). No `if` and no array index depends on secret data.
5. **Run the checks.** These are the same checks that CI runs on Linux and Windows:

   ```sh
   cargo fmt --all --check
   cargo clippy --workspace --all-targets -- -D warnings
   cargo test --workspace
   cargo deny check
   cargo audit
   sh scripts/check-age-features.sh        # Windows: scripts/check-age-features.ps1
   ```

   - The differential test T10 runs 1,000 random cases by default, which takes a few minutes. While you work, you
     can run fewer cases with `EONSEAL_DIFFTEST_CASES=50`. CI always runs the full count.
   - If you change the fuzzing code, also run
     `cargo clippy -p eonseal-core --features fuzzing --all-targets -- -D warnings`.
6. **Record the change.** Add a line under `Unreleased` in [CHANGELOG.md](CHANGELOG.md) for every change that
   users can notice. Update the README (CLI behaviour), `docs/` and SECURITY.md when your change affects them.
7. **Write in English.** Code, comments, documentation, commit messages, pull request texts, and CLI messages
   are all in English (INTENT.md §7 rule 10).

## Commit messages

- Start with a summary line in the imperative, at most 72 characters, prefixed with the area. For example:
  `CLI: reject an empty recipient file`. Common areas are `Core`, `CLI`, `Docs`, `CI`, `Tests` and `Deps`.
- In the body, say what changed and why, and name the INTENT.md rules and tests that the change covers, such as
  `K7, T12`.
- If you do not want your e-mail address in the public history, set your GitHub noreply address with
  `git config user.email`. You find this address on GitHub under Settings → Emails.

## Pull requests

- Fill in the pull request template and link the issue (`Fixes #123`).
- CI must pass on Linux and Windows.
- A maintainer reviews every pull request. Changes to cryptography, key handling, file parsing or the file format
  get a line-by-line review and the `security-sensitive` label. They can take longer.
- Maintainers merge with "Squash and merge". Rebase your branch only when GitHub reports a conflict.

## Being respectful

- Be kind and patient, and assume good intent.
- Criticise code and ideas, not people.
- Harassment, discrimination and personal attacks are not tolerated.

Maintainers may edit or delete comments, or block participants, who do not follow these rules. To report abuse,
use GitHub's "Report content" function on the comment.

## License

eonseal is licensed under either the [Apache License, Version 2.0](LICENSE-APACHE) or the
[MIT license](LICENSE-MIT), at your option. Unless you explicitly state otherwise, any contribution intentionally
submitted for inclusion in the work by you, as defined in the Apache-2.0 license, shall be dual licensed as above,
without any additional terms or conditions.
