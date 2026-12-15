# testdata

Test vectors and fixtures. Sources and SHA-256 hashes are in [SOURCES.md](SOURCES.md).

> **THROWAWAY TEST KEY — NEVER USE.** `t4b/identity.eonseal` is a test identity whose passphrase is published in
> `crates/eonseal-core/tests/t4b_frozen.rs`. Anyone can decrypt anything encrypted to `t4b/identity.pub`. Never
> encrypt real data to it and never copy it into a real key location.

- `kat/`: FrodoKEM-1344-SHAKE known-answer tests (T3).
- `acvp/`: ML-KEM-1024 ACVP vectors (T3, T8).
- `x25519/`: RFC 7748 vectors (T3).
- `t4a/`: combiner and wrap known-answer tests from an independent implementation (T4a, `gen_t4a.py`).
- `t4b/`: frozen end-to-end files (T4b). Never regenerated for an existing format version.
- `foreign/`: age X25519 and age post-quantum test-kit files with their public test identities (FR-9).

Line endings in this folder are never converted (`.gitattributes`: `testdata/** -text`).
