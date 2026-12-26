//! W3C Trace Context: the fields `traceparent` and `tracestate`.
//!
//! Both are read strictly. A `traceparent` that is not one starts a new trace, as the
//! recommendation says, and its `tracestate` is then not used.

/// The flag of a `traceparent` that says the sender records the trace.
pub const SAMPLED: u8 = 1;

/// What a `traceparent` says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Parent {
    pub trace_id: [u8; 16],
    pub span_id: [u8; 8],
    pub flags: u8,
}

impl Parent {
    pub fn sampled(&self) -> bool {
        self.flags & SAMPLED != 0
    }
}

/// The bytes of `text`, which are lowercase hex, two to a byte.
fn unhex<const N: usize>(text: &[u8]) -> Option<[u8; N]> {
    let digit = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    if text.len() != 2 * N {
        return None;
    }
    let mut out = [0; N];
    for (byte, pair) in out.iter_mut().zip(text.as_chunks::<2>().0) {
        *byte = digit(pair[0])? << 4 | digit(pair[1])?;
    }
    Some(out)
}

/// `bytes` in lowercase hex, into `out`, which is twice as long.
pub fn hex_into(bytes: &[u8], out: &mut [u8]) {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    for (pair, byte) in out.as_chunks_mut::<2>().0.iter_mut().zip(bytes) {
        pair[0] = DIGITS[usize::from(byte >> 4)];
        pair[1] = DIGITS[usize::from(byte & 15)];
    }
}

/// Reads a `traceparent` value (without the whitespace around it). A later version than `00` is
/// read by the fields that `00` has.
pub fn parse_traceparent(value: &[u8]) -> Option<Parent> {
    const LEN: usize = 55;
    if value.len() < LEN || value[2] != b'-' || value[35] != b'-' || value[52] != b'-' {
        return None;
    }
    let [version] = unhex::<1>(&value[..2])?;
    let longer_is_wrong = match version {
        0 => value.len() != LEN,
        0xff => true,
        _ => value.len() > LEN && value[LEN] != b'-',
    };
    if longer_is_wrong {
        return None;
    }
    let trace_id = unhex::<16>(&value[3..35])?;
    let span_id = unhex::<8>(&value[36..52])?;
    let [flags] = unhex::<1>(&value[53..LEN])?;
    (trace_id != [0; 16] && span_id != [0; 8]).then_some(Parent { trace_id, span_id, flags })
}

/// A `traceparent` of version `00`.
pub fn traceparent(trace_id: &[u8; 16], span_id: &[u8; 8], sampled: bool) -> [u8; 55] {
    let mut out = *b"00-00000000000000000000000000000000-0000000000000000-00";
    hex_into(trace_id, &mut out[3..35]);
    hex_into(span_id, &mut out[36..52]);
    out[54] = if sampled { b'1' } else { b'0' };
    out
}

/// A list has no more members than this.
const MOST_MEMBERS: usize = 32;

/// (A digit may come first: it may by the second edition of the recommendation, and by the first with an `@`.)
fn is_key(key: &[u8]) -> bool {
    let chars = |part: &[u8]| part.iter().all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'_' | b'-' | b'*' | b'/'));
    let starts = |part: &[u8]| part.first().is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit());
    match key.iter().position(|&c| c == b'@') {
        None => key.len() <= 256 && starts(key) && chars(key),
        Some(at) => {
            let (tenant, system) = (&key[..at], &key[at + 1..]);
            tenant.len() <= 241 && starts(tenant) && chars(tenant) && system.len() <= 14 && system.first().is_some_and(u8::is_ascii_lowercase) && chars(system)
        }
    }
}

fn is_value(value: &[u8]) -> bool {
    value.len() <= 256 && value.last().is_some_and(|&c| c != b' ') && value.iter().all(|&c| matches!(c, 0x20..=0x7e) && c != b',' && c != b'=')
}

/// Without the spaces and tabs around it.
fn trim(mut member: &[u8]) -> &[u8] {
    while let [b' ' | b'\t', rest @ ..] | [rest @ .., b' ' | b'\t'] = member {
        member = rest;
    }
    member
}

/// The `tracestate` of these fields, in their order: a single field as it is, several joined by
/// commas. `None`: there is nothing in them, or something that is not a list of the recommendation.
pub fn tracestate<'a>(fields: impl Iterator<Item = &'a [u8]>) -> Option<Vec<u8>> {
    let (mut out, mut keys) = (Vec::new(), Vec::<&[u8]>::new());
    for field in fields {
        for member in field.split(|&c| c == b',') {
            // (Whatever else is no text is in no member: the field goes on as it is.)
            let member = trim(member);
            if member.is_empty() {
                continue;
            }
            let eq = member.iter().position(|&c| c == b'=')?;
            let (key, value) = (&member[..eq], &member[eq + 1..]);
            if keys.len() == MOST_MEMBERS || !is_key(key) || !is_value(value) || keys.contains(&key) {
                return None;
            }
            keys.push(key);
        }
        if !out.is_empty() {
            out.push(b',');
        }
        out.extend_from_slice(field);
    }
    (!keys.is_empty()).then_some(out)
}
