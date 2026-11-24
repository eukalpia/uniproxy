//! Size and count limits applied while parsing.

/// Size and count limits for one parse.
///
/// The defaults match the usual proxy ceilings: a 16 KiB head, 101 fields,
/// an 8 KiB request-target, and 255 bytes for a field name (256 would wrap an 8-bit length, the CVE-2021-40346 class).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Maximum length of the start line plus all fields, including the blank line.
    pub max_head_bytes: usize,
    /// Maximum number of header fields. The output slice must also be this big.
    pub max_headers: usize,
    /// Maximum length of the request-target in bytes.
    pub max_target_len: usize,
    /// Maximum length of a field name in bytes.
    pub max_header_name_len: usize,
    /// Maximum length of a field value in bytes, after OWS is trimmed.
    pub max_header_value_len: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_head_bytes: 16_384,
            max_headers: 101,
            max_target_len: 8_192,
            max_header_name_len: 255,
            max_header_value_len: 8_192,
        }
    }
}
