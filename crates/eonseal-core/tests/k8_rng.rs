//! K8: the code uses only the OS RNG and aws-lc-rs's DRBG. This test scans the sources of eonseal-core and
//! eonseal-cli for names of non-cryptographic or seeded RNGs. (Code review covers the rest.)

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::path::{Path, PathBuf};

const FORBIDDEN: &[&str] = &[
    "SmallRng",
    "StdRng",
    "seed_from_u64",
    "from_seed",
    "fastrand",
    "thread_rng",
    "rand::rng",
    "OsRng",
    "ChaCha8Rng",
    "ChaCha12Rng",
    "ChaCha20Rng",
    "Xoshiro",
    "Pcg",
];

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

#[test]
fn k8_rng_is_os_rng() {
    let crates = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut files = Vec::new();
    for krate in ["eonseal-core", "eonseal-cli"] {
        let src = crates.join(krate).join("src");
        if src.exists() {
            rust_files(&src, &mut files);
        }
    }
    assert!(!files.is_empty());
    let mut found = Vec::new();
    for file in &files {
        let text = fs::read_to_string(file).unwrap();
        // Comments may name these RNGs (to explain why they are not used); code may not.
        let code = text.lines().filter(|l| !l.trim_start().starts_with("//"));
        for (line, name) in code.flat_map(|l| FORBIDDEN.iter().map(move |n| (l, n))) {
            if line.contains(name) {
                found.push(format!("{}: {name}", file.display()));
            }
        }
    }
    assert!(found.is_empty(), "forbidden RNG names found: {found:#?}");
    // The single place that builds the OS RNG.
    let rng = fs::read_to_string(crates.join("eonseal-core/src/rng.rs")).unwrap();
    assert!(rng.contains("UnwrapErr(SysRng)"));
}
