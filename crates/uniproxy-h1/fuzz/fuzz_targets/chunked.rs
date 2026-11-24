#![no_main]

use libfuzzer_sys::fuzz_target;
use uniproxy_h1::{ChunkedDecoder, H1Error};

/// Decodes `data` in one call per segment. Returns the body and whether the decoder finished.
fn decode_whole(data: &[u8]) -> Result<(Vec<u8>, bool), H1Error> {
    let mut dec = ChunkedDecoder::default();
    let mut out = Vec::new();
    let mut pos = 0;
    loop {
        let d = dec.decode(&data[pos..])?;
        if let Some(range) = d.data {
            out.extend_from_slice(&data[pos + range.start..pos + range.end]);
        }
        pos += d.consumed;
        if d.done {
            return Ok((out, true));
        }
        if d.consumed == 0 {
            return Ok((out, false));
        }
    }
}

/// Decodes `data` one byte per call. Returns the body and whether the decoder finished.
fn decode_bytewise(data: &[u8]) -> Result<(Vec<u8>, bool), H1Error> {
    let mut dec = ChunkedDecoder::default();
    let mut out = Vec::new();
    let mut pending: Vec<u8> = Vec::new();
    for &b in data {
        pending.push(b);
        loop {
            let d = dec.decode(&pending)?;
            if let Some(range) = d.data {
                out.extend_from_slice(&pending[range]);
            }
            pending.drain(..d.consumed);
            if d.done {
                return Ok((out, true));
            }
            if d.consumed == 0 {
                break;
            }
        }
    }
    Ok((out, false))
}

fuzz_target!(|data: &[u8]| {
    // Splitting the input must not change the result, success or error.
    assert_eq!(decode_whole(data), decode_bytewise(data), "split decode differs");
});
