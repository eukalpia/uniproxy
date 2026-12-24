//! Reading header fields. Names are compared without regard to case, and optional white space
//! around a value is not part of it (RFC 9110 5.5 and 5.6.3).

/// The values of every field with this name, in order. `name` is lower case.
pub(crate) fn values<'a, I>(headers: I, name: &'static [u8]) -> impl Iterator<Item = &'a [u8]>
where
    I: Iterator<Item = (&'a [u8], &'a [u8])>,
{
    headers
        .filter(move |(n, _)| n.eq_ignore_ascii_case(name))
        .map(|(_, v)| trim(v))
}

/// Whether a field with this name is present at all. `name` is lower case.
pub(crate) fn has<'a, I>(headers: &I, name: &'static [u8]) -> bool
where
    I: Iterator<Item = (&'a [u8], &'a [u8])> + Clone,
{
    headers.clone().any(|(n, _)| n.eq_ignore_ascii_case(name))
}

/// Without leading and trailing spaces and tabs.
pub(crate) fn trim(bytes: &[u8]) -> &[u8] {
    let is_ows = |b: &u8| *b == b' ' || *b == b'\t';
    let start = bytes.iter().position(|b| !is_ows(b)).unwrap_or(bytes.len());
    let end = bytes.iter().rposition(|b| !is_ows(b)).map_or(start, |i| i + 1);
    bytes.get(start..end).unwrap_or(&[])
}
