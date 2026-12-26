#![no_main]

//! Sequences of what can happen to the caches of two threads, checked against a model: see `tests/model.rs`.

use libfuzzer_sys::fuzz_target;

#[path = "../../tests/model.rs"]
mod model;

fuzz_target!(|data: &[u8]| model::run(data));
