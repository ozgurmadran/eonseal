//! Compiles the FrodoKEM-1344-SHAKE C reference code (c/README.md) for the differential test T10.

fn main() {
    let os = match std::env::var("CARGO_CFG_TARGET_OS").as_deref() {
        Ok("windows") => "WINDOWS",
        _ => "NIX",
    };
    let arch = match std::env::var("CARGO_CFG_TARGET_ARCH").as_deref() {
        Ok("x86_64") => "_AMD64_",
        Ok("x86") => "_X86_",
        Ok("aarch64" | "arm") => "_ARM_",
        other => panic!("eonseal-difftest: unsupported target architecture {other:?}"),
    };
    cc::Build::new()
        .file("c/reference/FrodoKEM/src/frodo1344.c")
        .file("c/reference/FrodoKEM/src/util.c")
        .file("c/reference/common/sha3/fips202.c")
        .file("c/difftest_random.c")
        .include("c/reference/FrodoKEM/src")
        .define(os, None)
        .define(arch, None)
        // The plain reference implementation, with SHAKE-128 for matrix A (the SHAKE variant).
        .define("_REFERENCE_", None)
        .define("_SHAKE128_FOR_A_", None)
        // Vendored code, kept unmodified: its warnings are not ours to fix.
        .warnings(false)
        .compile("frodo1344_reference");
    println!("cargo:rerun-if-changed=c");
}
