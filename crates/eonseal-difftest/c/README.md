# FrodoKEM C reference code (test-only)

`reference/` holds the FrodoKEM-1344-SHAKE C reference implementation by the FrodoKEM designers, used only by the
differential test T10 (INTENT.md K9). It is compiled by `build.rs` into this test-only crate and **never** into
an eonseal release binary.

- Source: <https://github.com/microsoft/PQCrypto-LWEKE>, commit `755bfbdf727e937b0399a270149b480efb3a458c` (the
  same commit as the KAT file in `testdata/kat/`). Archive
  `https://codeload.github.com/microsoft/PQCrypto-LWEKE/tar.gz/755bfbdf727e937b0399a270149b480efb3a458c`,
  SHA-256 `8ff2ce3ae98bc3f33a45d501d64f424a68584ef887b795fe07405df4687bd34f`, downloaded 2026-12-15.
- License: MIT, Copyright (c) Microsoft Corporation; see `reference/LICENSE`.
- The files below are copied **unmodified**, in their original directory layout (`FrodoKEM/src/…` from the
  archive's `FrodoKEM/src/`, `common/…` from its `common/`). `.gitattributes` keeps them byte for byte.
- Build configuration (`build.rs`): `_REFERENCE_` (the plain reference implementation, `frodo_macrify_reference.c`),
  `_SHAKE128_FOR_A_` (SHAKE-128 for matrix A: the SHAKE variant), `WINDOWS` or `NIX`, and the target
  architecture. The archive's `random.c` is not used: `difftest_random.c` (ours) supplies a test-controlled
  `randombytes()`.

| File | SHA-256 |
|---|---|
| `reference/FrodoKEM/src/api_frodo1344.h` | `277f55110865fdaba891fcfea8169fa331ba2e2bff06a0b80f55669fc965841d` |
| `reference/FrodoKEM/src/config.h` | `2a75fb92d1c0c320b616176b8db050cc015b124c943111a5830cea6cd6f74f06` |
| `reference/FrodoKEM/src/frodo1344.c` | `78a92e00af72e5df3ef07a6caa9a4cb7d974ebc870d77860163bff1bf52d92fc` |
| `reference/FrodoKEM/src/frodo_macrify.h` | `c1f1c09b0c8079871cbe5d2664917f7ac531b24b696964d3e2211eb11784bdef` |
| `reference/FrodoKEM/src/frodo_macrify_reference.c` | `6a115fa3c5f1f44240f7606637679eb5ddd15ade9474e1289127a7dfc07af0b5` |
| `reference/FrodoKEM/src/kem.c` | `968c8b5ee7abaa7fe49a54bc8efeeb132032c2ba4e72ab1c5675ad13f1565665` |
| `reference/FrodoKEM/src/noise.c` | `d29f0d3133ee1d2bf86953b2d102ffdecfbe2f40bdc387c0d196c1b16ba014ac` |
| `reference/FrodoKEM/src/util.c` | `8ebaaf84b42224bf3c6cfeab87fa4b56578ea1cdb22bada7df66dfdde7777985` |
| `reference/LICENSE` | `27ebda9d51f0a56b7e281ccd8230a27236dcb51c05f64b07869ecf6e965d68b0` |
| `reference/common/random/random.h` | `1a468c68f8f208ec41de071c67678db59808656a0e8c89d916b0f135320b7282` |
| `reference/common/sha3/fips202.c` | `4ea6d50c6f306ba45cdb90cc80705bc52035770964d520c7b2932c4d2f7ad3c9` |
| `reference/common/sha3/fips202.h` | `4c7baf0ccc2bddc17b359b78016ecedf7709c874f9f0afdc1774a60731f550d7` |

The reference code keeps matrix A (1344 × 1344 16-bit values, about 3.6 MB) on the stack, so the Rust wrapper
runs every call on a thread with a 32 MiB stack.
