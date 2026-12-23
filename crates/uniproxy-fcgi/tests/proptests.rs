//! Property tests: any split of the input gives the same answer, no input panics, and no name is
//! ever sent twice.
use crate::common::{Req, id, records};
use proptest::prelude::*;
use uniproxy_fcgi::{Decoder, Event, Header, Status, parse_cgi_head};

/// A record as bytes, with `pad` zero bytes after the content.
fn rec(kind: u8, request: u16, content: &[u8], pad: u8) -> Vec<u8> {
    let mut v = vec![1, kind, (request >> 8) as u8, request as u8, (content.len() >> 8) as u8, content.len() as u8, pad, 0];
    v.extend_from_slice(content);
    v.extend(std::iter::repeat_n(0, usize::from(pad)));
    v
}

/// Decodes `wire` fed in pieces of the given sizes. Returns the body bytes, the error bytes and
/// the number of events, or the error.
fn decode_pieces(wire: &[u8], cuts: &[usize]) -> Result<(Vec<u8>, Vec<u8>, usize, bool), uniproxy_fcgi::FcgiError> {
    let mut dec = Decoder::new(id(1));
    let (mut out, mut err, mut events) = (Vec::new(), Vec::new(), 0);
    let mut pending: Vec<u8> = Vec::new();
    let mut at = 0;
    let mut pieces = cuts.iter().copied().cycle();
    while at < wire.len() {
        let n = pieces.next().unwrap_or(1).clamp(1, wire.len() - at);
        pending.extend_from_slice(&wire[at..at + n]);
        at += n;
        loop {
            let step = dec.decode(&pending)?;
            match step.event {
                Some(Event::Stdout(r)) => out.extend_from_slice(&pending[r]),
                Some(Event::Stderr(r)) => err.extend_from_slice(&pending[r]),
                Some(_) => events += 1,
                None => {}
            }
            pending.drain(..step.consumed);
            if step.consumed == 0 {
                break;
            }
        }
    }
    Ok((out, err, events, dec.is_done()))
}

/// Records of random kinds for the application and random content, with random padding.
fn wire_strategy() -> impl Strategy<Value = Vec<u8>> {
    let record = (prop_oneof![Just(6u8), Just(7u8)], proptest::collection::vec(any::<u8>(), 0..300), 0u8..8)
        .prop_map(|(kind, content, pad)| rec(kind, 1, &content, pad));
    proptest::collection::vec(record, 0..12).prop_map(|recs| {
        let mut w: Vec<u8> = recs.concat();
        w.extend(rec(3, 1, &[0, 0, 0, 0, 0, 0, 0, 0], 0));
        w
    })
}

proptest! {
    #[test]
    fn every_split_of_the_input_gives_the_same_result(
        wire in wire_strategy(),
        cuts in proptest::collection::vec(1usize..40, 1..8),
    ) {
        let whole = decode_pieces(&wire, &[wire.len().max(1)]).unwrap();
        let split = decode_pieces(&wire, &cuts).unwrap();
        prop_assert_eq!(whole, split);
    }

    #[test]
    fn arbitrary_bytes_never_panic_the_decoder(
        bytes in proptest::collection::vec(any::<u8>(), 0..600),
        cuts in proptest::collection::vec(1usize..40, 1..8),
    ) {
        let _ = decode_pieces(&bytes, &cuts);
    }

    #[test]
    fn arbitrary_bytes_never_panic_the_cgi_head(
        bytes in proptest::collection::vec(any::<u8>(), 0..600),
        max in 0usize..700,
    ) {
        let mut slots = [Header::default(); 8];
        if let Ok(Status::Complete { head_len, .. }) = parse_cgi_head(&bytes, max, &mut slots) {
            prop_assert!(head_len <= bytes.len());
        }
    }

    #[test]
    fn a_cgi_head_is_partial_until_it_is_complete_and_then_stays_the_same(
        fields in proptest::collection::vec(("[A-Za-z][A-Za-z-]{0,8}", "[ -~]{0,20}"), 0..5),
        body in proptest::collection::vec(any::<u8>(), 0..20),
    ) {
        let mut buf = Vec::new();
        for (n, v) in &fields {
            buf.extend_from_slice(format!("{n}: {v}\r\n").as_bytes());
        }
        let head_only = buf.len();
        buf.extend_from_slice(b"\r\n");
        buf.extend_from_slice(&body);
        let mut slots = [Header::default(); 8];
        let whole = parse_cgi_head(&buf, 4096, &mut slots).unwrap();
        let Status::Complete { head_len, .. } = whole else { panic!("complete input") };
        prop_assert_eq!(head_len, head_only + 2);
        for cut in 0..head_len {
            let mut s = [Header::default(); 8];
            prop_assert_eq!(parse_cgi_head(&buf[..cut], 4096, &mut s).unwrap(), Status::Partial, "cut {}", cut);
        }
    }

    #[test]
    fn no_name_is_ever_sent_twice(
        names in proptest::collection::vec("[A-Za-z_-]{1,6}", 0..8),
        values in proptest::collection::vec("[ -~]{0,12}", 0..8),
        extra in proptest::collection::vec(("[A-Za-z_-]{1,8}", "[ -~]{0,6}"), 0..4),
    ) {
        let mut r = Req::get("/a/b.php?q=1");
        r.headers = names.iter().zip(values.iter().cycle())
            .map(|(n, v)| (n.as_bytes().to_vec(), v.as_bytes().to_vec()))
            .collect();
        r.extra = extra.iter().map(|(n, v)| (n.as_bytes().to_vec(), v.as_bytes().to_vec())).collect();
        let mut out = Vec::new();
        if r.write_into(&mut out).is_ok() {
            let recs = records(&out);
            prop_assert_eq!(recs.last().map(|x| x.content.len()), Some(0));
            let p = r.params().unwrap();
            let mut seen = std::collections::HashSet::new();
            for (n, _) in &p {
                prop_assert!(seen.insert(n.clone()), "{} sent twice", String::from_utf8_lossy(n));
            }
        }
    }
}
