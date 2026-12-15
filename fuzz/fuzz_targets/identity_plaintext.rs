//! Fuzz target: The identity plaintext decoder (D-1) and the K5 load checks.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    eonseal_core::fuzzing::parse_identity_plaintext(data);
});
