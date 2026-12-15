//! Fuzz target: K2 decapsulation of one eonseal-h3-v1 stanza (see the modes in eonseal_core::fuzzing).
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    eonseal_core::fuzzing::unwrap_stanza_body(data);
});
