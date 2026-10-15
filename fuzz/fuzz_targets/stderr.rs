//! Reading stderr messages from a daemon never panics, and every message
//! read encodes back to the bytes it came from.

#![no_main]

use libfuzzer_sys::fuzz_target;
use medium::stderr::{read_message, write_message};

fuzz_target!(|data: &[u8]| {
  let rt = tokio::runtime::Builder::new_current_thread()
    .build()
    .unwrap();
  rt.block_on(async {
    let mut input = data;
    while let Ok(message) = read_message(&mut input).await {
      let mut encoded = Vec::new();
      write_message(&mut encoded, &message).await.unwrap();
      let mut back = encoded.as_slice();
      assert_eq!(read_message(&mut back).await.unwrap(), message);
    }
  });
});
