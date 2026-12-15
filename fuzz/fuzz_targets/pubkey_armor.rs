//! Fuzz target: The public key armor parser (D-3).
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    eonseal_core::fuzzing::parse_public_key_armor(data);
});
