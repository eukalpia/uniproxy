#![no_main]

//! Differential check: an accepted request head is re-serialized from its parsed fields and
//! parsed again. The second parse must give the same fields, and the same input bytes must
//! give the same result when cut to the head.

use libfuzzer_sys::fuzz_target;
use uniproxy_h1::{Header, Limits, Method, Status, Version, parse_request};

fn method_bytes<'a>(m: &Method<'a>) -> &'a [u8] {
    match *m {
        Method::Get => b"GET",
        Method::Head => b"HEAD",
        Method::Post => b"POST",
        Method::Put => b"PUT",
        Method::Delete => b"DELETE",
        Method::Connect => b"CONNECT",
        Method::Options => b"OPTIONS",
        Method::Trace => b"TRACE",
        Method::Patch => b"PATCH",
        Method::Other(b) => b,
    }
}

type Fields = (Vec<u8>, Vec<u8>, Version, Vec<(Vec<u8>, Vec<u8>)>);

fn fields(data: &[u8], limits: &Limits) -> Option<(Fields, usize)> {
    let mut headers = [Header::default(); 128];
    match parse_request(data, limits, &mut headers) {
        Ok(Status::Complete { value, head_len }) => {
            let f = (
                method_bytes(&value.method).to_vec(),
                value.target.to_vec(),
                value.version,
                value
                    .headers
                    .iter()
                    .map(|h| (h.name.to_vec(), h.value.to_vec()))
                    .collect(),
            );
            Some((f, head_len))
        }
        _ => None,
    }
}

fuzz_target!(|data: &[u8]| {
    let limits = Limits::default();
    let Some((original, head_len)) = fields(data, &limits) else {
        return;
    };
    assert!(head_len <= data.len());

    // The head alone parses to the same fields and the same length.
    assert_eq!(fields(&data[..head_len], &limits), Some((original.clone(), head_len)));

    // Re-serialize the parsed fields in canonical form.
    let (method, target, version, headers) = &original;
    let mut wire = Vec::with_capacity(head_len + 64);
    wire.extend_from_slice(method);
    wire.push(b' ');
    wire.extend_from_slice(target);
    wire.push(b' ');
    wire.extend_from_slice(match version {
        Version::Http10 => b"HTTP/1.0",
        Version::Http11 => b"HTTP/1.1",
    });
    wire.extend_from_slice(b"\r\n");
    for (name, value) in headers {
        wire.extend_from_slice(name);
        wire.extend_from_slice(b": ");
        wire.extend_from_slice(value);
        wire.extend_from_slice(b"\r\n");
    }
    wire.extend_from_slice(b"\r\n");

    let again = fields(&wire, &limits);
    assert_eq!(
        again,
        Some((original, wire.len())),
        "re-serialized head parses differently; wire = {:?}",
        String::from_utf8_lossy(&wire)
    );
});
