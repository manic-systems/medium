//! Copying a NAR never panics, and what it copies is a prefix of the input.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
  let rt = tokio::runtime::Builder::new_current_thread()
    .build()
    .unwrap();
  let mut input = data;
  let mut out = Vec::new();
  if rt.block_on(medium::nar::copy(&mut input, &mut out)).is_ok() {
    assert_eq!(out, data[..data.len() - input.len()]);
  }
});
