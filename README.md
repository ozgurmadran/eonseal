# eonseal

Quantum-resistant encryption of files at rest, for data that must stay secret for decades.

- **File format:** [age v1](https://age-encryption.org/v1). eonseal adds exactly one recipient type,
  `eonseal-h3-v1`, a triple-hybrid KEM: **X25519 + ML-KEM-1024 + FrodoKEM-1344-SHAKE**. To open a file, an
  attacker must break all three.
- **Status:** pre-release, not audited. Do not use it for real data before the external audit (milestone M5).
- **Design:** [INTENT.md](INTENT.md) is the binding design document.

The repository has two crates: `eonseal-core` (the library) and `eonseal-cli` (the `eonseal` binary).

## Usage

```sh
eonseal keygen                                  # create your identity and public key (asks for a passphrase)
eonseal encrypt -r alice.pub -o notes.txt.age notes.txt
eonseal decrypt -o notes.txt notes.txt.age      # asks for your passphrase
```

| Command | What it does |
|---|---|
| `eonseal keygen [-o id.eonseal] [--pub id.pub] [--force]` | Creates an identity, saves it encrypted with a passphrase you type twice, and writes the public key file. Prints both paths and the fingerprint. |
| `eonseal pubkey [-i id.eonseal]` | Prints the public key file of an identity, including its `Fingerprint:` line. |
| `eonseal fingerprint id.pub` | Prints the fingerprint of a public key file. |
| `eonseal passwd [-i id.eonseal]` | Changes the passphrase of an identity file in place. |
| `eonseal encrypt -r id.pub [-r ...] [-a] [-o output] [--force] [input]` | Encrypts to up to 255 recipients. `-a`/`--armor` writes ASCII-armored text. |
| `eonseal decrypt [-i id.eonseal ...] [-o output] [--force] [input]` | Decrypts a binary or armored file. |
| `eonseal inspect [file]` | Shows the format version and which known recipient types a file contains. Needs no key. |
| `eonseal rekey [-i id.eonseal ...] -r new.pub [-r ...] file` | Re-encrypts a file in place to new recipients under a fresh file key. Keeps the binary or armored form. |

Details:

- **Default identity.** Without `-o` (keygen) or `-i` (pubkey, passwd, decrypt, rekey), eonseal uses
  `%LOCALAPPDATA%\eonseal\identity.eonseal` on Windows and `$XDG_CONFIG_HOME/eonseal/identity.eonseal` (or
  `~/.config/eonseal/identity.eonseal`) elsewhere. `keygen` writes the public key next to the identity with the
  extension `.pub` unless `--pub` is given.
- **Standard input and output.** For `encrypt`, `decrypt` and `inspect`, a missing input or `-` means standard
  input, and a missing `-o` or `-o -` means standard output. `encrypt` refuses to write binary output to a
  terminal; use `--armor` or `-o`.
- **Decrypting to standard output** releases plaintext before the end of the file is verified. eonseal prints a
  warning; trust the output only if eonseal exits with status 0. With `-o FILE`, the file appears only after the
  whole input verified.
- **No overwriting by accident.** `keygen`, `encrypt` and `decrypt` refuse to replace an existing file unless
  `--force` is given; they refuse before asking for a passphrase.
- **Atomic output.** Files are written to a temporary `.eonseal-tmp-*` file beside the target and renamed only on
  success. If eonseal is killed, such a file can remain and can hold unverified partial plaintext: delete it.
- **Passphrases are typed on the terminal only.** There is deliberately no flag, environment variable, file or
  descriptor for passphrases, so `decrypt`, `pubkey`, `passwd` and `rekey` cannot run unattended (from scripts or
  cron). Programs that need automation use the `eonseal-core` library, which takes the passphrase as a
  `SecretString`. A new passphrase needs at least 12 characters.
- **age files from other tools.** By default only `eonseal-h3-v1` files are accepted. For importing existing age
  files, `decrypt` and `rekey` take `--allow-foreign-decrypt` (age post-quantum `mlkem768x25519`) and
  `--allow-legacy-decrypt` (age X25519, not quantum-resistant), together with `--age-identity FILE` (a key file
  as `age-keygen` writes it; repeatable). Each flag prints a warning. Passphrase-encrypted (scrypt) and SSH age
  files are not supported. To move an age file to eonseal:

  ```sh
  eonseal rekey --allow-legacy-decrypt --age-identity key.txt -r me.pub old.age
  ```

- `--verbose` adds internal error details (positions, offsets) to error messages.

Exit codes:

| Code | Meaning |
|---|---|
| 0 | Success |
| 1 | I/O or internal error, including an existing output file without `--force` |
| 2 | Usage error |
| 3 | No matching key: the file was not encrypted to the given identities |
| 4 | The file is corrupted or was modified, or exceeds the header limits |
| 5 | Key file error: invalid identity or public key file, wrong passphrase, bad permissions, or a new passphrase that is too short or typed differently twice |
| 6 | Policy error: no recipients, more than 255 recipients, mixed recipient types, or a foreign or legacy file without the opt-in flag |

## Documentation

- [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md): what eonseal protects against, and what it does not.
- [docs/KEY_BACKUP.md](docs/KEY_BACKUP.md): **read before encrypting anything important.** Losing the identity
  file or its passphrase means losing the data.
- [docs/FORMAT.md](docs/FORMAT.md): the file and key formats.
- [SECURITY.md](SECURITY.md): known limitations and how to report a vulnerability.
- [CHANGELOG.md](CHANGELOG.md): what has changed.

## Contributing

Contributions are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md) before you open a pull request: eonseal's
design rules in [INTENT.md](INTENT.md) are binding for every change. Report vulnerabilities privately, as
[SECURITY.md](SECURITY.md) describes, never in a public issue. Maintainers follow
[docs/MAINTAINING.md](docs/MAINTAINING.md).

## Building

eonseal is written in Rust (MSRV 1.89). `aws-lc-rs` compiles AWS-LC from C sources, so a C compiler and CMake
are needed on every platform.

### Windows (x86_64), verified

Verified on Windows 10 on 2026-12-15 with:

| Tool | Version | Install |
|---|---|---|
| Visual Studio 2022 Build Tools, workload `Microsoft.VisualStudio.Workload.VCTools` (MSVC linker and C compiler) | 17.14 | Visual Studio Installer |
| CMake | 4.4.4 | `winget install --id Kitware.CMake -e --scope machine` (elevated shell) |
| NASM | 3.02 | `winget install --id NASM.NASM -e --scope machine` (elevated shell), then add `C:\Program Files\NASM` to `PATH` |
| rustup, rustc, cargo | rustup 1.29.3, rustc 1.100.1 (`stable-x86_64-pc-windows-msvc`) | `winget install --id Rustlang.Rustup -e` (normal, non-elevated shell) |

In an elevated shell, winget refuses user-scope installs; `--scope machine` avoids that. rustup always installs
per user, so run it in a normal shell. The first debug build of the workspace takes about 3.5 minutes.

### Linux (x86_64)

Install a C compiler, CMake and Rust (for example `build-essential cmake` on Debian or Ubuntu, and rustup).
The CI runs on `ubuntu-latest`.

### Commands

```sh
cargo build --release -p eonseal-cli     # the eonseal binary: target/release/eonseal
cargo test --workspace
```

The checks that CI runs on every change (INTENT.md §7 rule 6):

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo deny check          # cargo install --locked cargo-deny
cargo audit               # cargo install --locked cargo-audit
sh scripts/check-age-features.sh        # or scripts/check-age-features.ps1 on Windows (T7(c))
```

## License

eonseal is licensed under either of

- the Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE)), or
- the MIT license ([LICENSE-MIT](LICENSE-MIT)),

at your option.

The FrodoKEM C reference code in `crates/eonseal-difftest/c/reference/` keeps its own MIT license
([LICENSE](crates/eonseal-difftest/c/reference/LICENSE)). Only the test-only `eonseal-difftest` crate uses it;
it is not part of the `eonseal` binary.

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in the work by you,
as defined in the Apache-2.0 license, shall be dual licensed as above, without any additional terms or conditions.
