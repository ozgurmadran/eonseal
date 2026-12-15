//! Test-only crate (INTENT.md K9, T10): the FrodoKEM-1344-SHAKE C reference code by the FrodoKEM designers
//! (`c/README.md`), compiled by `build.rs`, behind a small safe API. The differential test in
//! `tests/t10_difftest.rs` compares it with `frodo-kem`. Nothing here is part of an eonseal release build.
//!
//! The C code draws its randomness from `randombytes()`, which `c/difftest_random.c` serves from a queue that
//! each call fills with exactly the bytes it should consume. A call fails if the C code asks for more, or
//! takes fewer, than it was given.

use std::os::raw::c_int;

/// FrodoKEM-1344 public key length (`CRYPTO_PUBLICKEYBYTES`).
pub const PK_LEN: usize = 21_520;
/// FrodoKEM-1344 secret key length (`CRYPTO_SECRETKEYBYTES`).
pub const SK_LEN: usize = 43_088;
/// FrodoKEM-1344 ciphertext length (`CRYPTO_CIPHERTEXTBYTES`).
pub const CT_LEN: usize = 21_696;
/// Shared secret length (`CRYPTO_BYTES`).
pub const SS_LEN: usize = 32;
/// Random input of key generation: `s` (32) ‖ `seedSE` (64) ‖ `z` (16).
pub const KEYGEN_RANDOM_LEN: usize = 112;
/// Random input of encapsulation: `mu` (32) ‖ `salt` (64).
pub const ENCAPS_RANDOM_LEN: usize = 96;
/// The reference code keeps matrix A (about 3.6 MB) on the stack; every call runs on a thread this large.
pub const C_STACK_SIZE: usize = 32 * 1024 * 1024;

#[allow(unsafe_code)]
mod ffi {
    use std::os::raw::c_int;

    unsafe extern "C" {
        pub(crate) fn crypto_kem_keypair_Frodo1344(pk: *mut u8, sk: *mut u8) -> c_int;
        pub(crate) fn crypto_kem_enc_Frodo1344(ct: *mut u8, ss: *mut u8, pk: *const u8) -> c_int;
        pub(crate) fn crypto_kem_dec_Frodo1344(ss: *mut u8, ct: *const u8, sk: *const u8) -> c_int;
        pub(crate) fn difftest_set_random(bytes: *const u8, len: usize);
        pub(crate) fn difftest_random_left() -> usize;
    }
}

/// Why a call into the C reference code failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CError {
    /// The C function returned a non-zero status (for example, it asked for more random bytes than queued).
    Status(c_int),
    /// The C function returned success but left this many queued random bytes unused.
    UnusedRandomness(usize),
}

/// Runs `f` on a thread with [`C_STACK_SIZE`] bytes of stack.
fn on_c_stack<T: Send>(f: impl FnOnce() -> T + Send) -> T {
    std::thread::scope(|scope| {
        std::thread::Builder::new()
            .name("frodo-c-reference".to_owned())
            .stack_size(C_STACK_SIZE)
            .spawn_scoped(scope, f)
            .expect("cannot start a thread for the C reference code")
            .join()
            .expect("the C reference wrapper panicked")
    })
}

/// Queues `random` for `randombytes()` on the current thread, runs `call`, clears the queue, and checks the
/// status and that every queued byte was used.
fn with_random(random: &[u8], call: impl FnOnce() -> c_int) -> Result<(), CError> {
    #[allow(unsafe_code)]
    // SAFETY: the queue points into `random`, which outlives this function; it is cleared again below, before
    // `random` can go out of scope. The queue is thread-local in C, so other threads are not affected.
    unsafe {
        ffi::difftest_set_random(random.as_ptr(), random.len());
    }
    let status = call();
    #[allow(unsafe_code)]
    // SAFETY: reads and then clears the thread-local queue state; no pointer is dereferenced.
    let left = unsafe {
        let left = ffi::difftest_random_left();
        ffi::difftest_set_random(std::ptr::null(), 0);
        left
    };
    if status != 0 {
        return Err(CError::Status(status));
    }
    if left != 0 {
        return Err(CError::UnusedRandomness(left));
    }
    Ok(())
}

/// `crypto_kem_keypair`: returns `(pk, sk)` generated from `random`.
pub fn keypair(random: &[u8; KEYGEN_RANDOM_LEN]) -> Result<(Vec<u8>, Vec<u8>), CError> {
    on_c_stack(|| {
        let mut pk = vec![0u8; PK_LEN];
        let mut sk = vec![0u8; SK_LEN];
        with_random(random, || {
            #[allow(unsafe_code)]
            // SAFETY: `pk` and `sk` are writable buffers of exactly the lengths the function writes
            // (api_frodo1344.h), and this thread has the stack the reference code needs.
            unsafe {
                ffi::crypto_kem_keypair_Frodo1344(pk.as_mut_ptr(), sk.as_mut_ptr())
            }
        })?;
        Ok((pk, sk))
    })
}

/// `crypto_kem_enc`: returns `(ct, ss)` for `pk`, with `random` = `mu ‖ salt`.
pub fn encapsulate(
    pk: &[u8; PK_LEN],
    random: &[u8; ENCAPS_RANDOM_LEN],
) -> Result<(Vec<u8>, [u8; SS_LEN]), CError> {
    on_c_stack(|| {
        let mut ct = vec![0u8; CT_LEN];
        let mut ss = [0u8; SS_LEN];
        with_random(random, || {
            #[allow(unsafe_code)]
            // SAFETY: `ct` and `ss` are writable buffers of the lengths the function writes, `pk` is a readable
            // buffer of the length it reads, and this thread has the stack the reference code needs.
            unsafe {
                ffi::crypto_kem_enc_Frodo1344(ct.as_mut_ptr(), ss.as_mut_ptr(), pk.as_ptr())
            }
        })?;
        Ok((ct, ss))
    })
}

/// `crypto_kem_dec`: returns the shared secret for `ct` under `sk` (implicit rejection for an invalid `ct`).
pub fn decapsulate(ct: &[u8; CT_LEN], sk: &[u8; SK_LEN]) -> Result<[u8; SS_LEN], CError> {
    on_c_stack(|| {
        let mut ss = [0u8; SS_LEN];
        with_random(&[], || {
            #[allow(unsafe_code)]
            // SAFETY: `ss` is a writable buffer of the length the function writes, `ct` and `sk` are readable
            // buffers of the lengths it reads, and this thread has the stack the reference code needs.
            unsafe {
                ffi::crypto_kem_dec_Frodo1344(ss.as_mut_ptr(), ct.as_ptr(), sk.as_ptr())
            }
        })?;
        Ok(ss)
    })
}
