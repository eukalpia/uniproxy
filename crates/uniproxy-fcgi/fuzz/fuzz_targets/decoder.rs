#![no_main]

use libfuzzer_sys::fuzz_target;
use uniproxy_fcgi::{Decoder, Event, FcgiError, RequestId};

/// Decodes `data` in pieces of `chunk` bytes. Returns the body bytes and the error bytes, or the error.
fn decode(data: &[u8], chunk: usize) -> Result<(Vec<u8>, Vec<u8>, bool), FcgiError> {
    let mut dec = Decoder::new(RequestId::new(1).expect("non-zero"));
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let mut pending: Vec<u8> = Vec::new();
    for piece in data.chunks(chunk) {
        pending.extend_from_slice(piece);
        loop {
            let step = dec.decode(&pending)?;
            match step.event {
                Some(Event::Stdout(r)) => out.extend_from_slice(&pending[r]),
                Some(Event::Stderr(r)) => err.extend_from_slice(&pending[r]),
                _ => {}
            }
            pending.drain(..step.consumed);
            if step.consumed == 0 {
                break;
            }
        }
    }
    Ok((out, err, dec.is_done()))
}

fuzz_target!(|data: &[u8]| {
    // Splitting the input must not change the result, success or error.
    let whole = decode(data, data.len().max(1));
    let bytewise = decode(data, 1);
    assert_eq!(whole, bytewise, "split decode differs");
});
