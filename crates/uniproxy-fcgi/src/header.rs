//! A header field, borrowed from the input.

/// One field: a name and a value, both as sent. The value has no surrounding white space.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Header<'b> {
    /// Field name, as sent.
    pub name: &'b [u8],
    /// Field value, as sent, without surrounding white space.
    pub value: &'b [u8],
}

/// True if `name` is a token (RFC 9110 5.6.2): the only names a header may have.
pub fn is_token(name: &[u8]) -> bool {
    !name.is_empty() && name.iter().all(|&b| is_tchar(b))
}

/// True if `value` can be the value of a header or of a parameter: many programs would see it end,
/// or another line begin, at one of the bytes that it may not have.
pub fn is_value(value: &[u8]) -> bool {
    !value.iter().any(|b| matches!(b, 0 | b'\r' | b'\n'))
}

/// True if `name` equals `other` ignoring ASCII case.
pub fn name_eq(name: &[u8], other: &[u8]) -> bool {
    name.eq_ignore_ascii_case(other)
}

fn is_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}
