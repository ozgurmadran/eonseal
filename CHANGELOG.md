# Changelog

This file lists the notable changes to eonseal. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Releases will use
[Semantic Versioning](https://semver.org/).

The file format has no version of its own here. The `eonseal-h3-v1` recipient type (INTENT.md K2) never
changes; a new format would get a new recipient type. Known limitations are listed in [SECURITY.md](SECURITY.md).

How to add an entry: see [CONTRIBUTING.md](CONTRIBUTING.md). Write one line per change under `Unreleased`, in the
group that fits (`Added`, `Changed`, `Deprecated`, `Removed`, `Fixed`, `Security`), and link the pull request.

## [Unreleased]

eonseal has no release yet. It has not been audited; do not use it for real data before the external audit
(milestone M5).

### Added

- The `eonseal-h3-v1` age recipient type: X25519 + ML-KEM-1024 + FrodoKEM-1344-SHAKE, joined by a SHA3-256
  combiner (INTENT.md K2). (M1)
- Identity files: armored age scrypt files with work factor log N = 20. Passphrases are NFC-normalized and need
  at least 12 characters. Public key files with armor and a fingerprint (INTENT.md K5). (M1)
- Stream and file API with atomic output files (INTENT.md K7). (M2)
- Resource limits: at most 255 recipients when encrypting; at most 256 stanzas and a 9 MiB header when decrypting
  (INTENT.md K2). (M2)
- Opt-in decryption of existing age files: `--allow-foreign-decrypt` for age post-quantum files and
  `--allow-legacy-decrypt` for age X25519 files, with `--age-identity`. (M2)
- The `eonseal` command-line tool: `keygen`, `pubkey`, `fingerprint`, `passwd`, `encrypt` (with `--armor`) and
  `decrypt`, with documented exit codes. (M2)
- CLI commands `inspect` and `rekey`. (M3)
- Documentation: [FORMAT](docs/FORMAT.md), [THREAT_MODEL](docs/THREAT_MODEL.md),
  [KEY_BACKUP](docs/KEY_BACKUP.md) and [SECURITY](SECURITY.md). (M3)
- Fuzz targets for the public key armor, the identity plaintext and the stanza body; a Miri test subset in CI; a
  differential test of `frodo-kem` against the FrodoKEM C reference code (T10). (M4, partial)
- License MIT OR Apache-2.0. A contribution guide, a maintainer guide, issue and pull request templates, and a
  Dependabot configuration.
