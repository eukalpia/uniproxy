//! The body of a 206 with several ranges: `multipart/byteranges` (RFC 9110 14.6).

use crate::answer::Part;

/// The parts and the exact byte count of the body. `ranges` are satisfiable, sorted and
/// disjoint, and lie inside a file of `len` bytes.
pub(crate) fn build(
    ranges: &[(u64, u64)],
    len: u64,
    boundary: &str,
    content_type: &str,
) -> (Vec<Part>, u64) {
    let mut parts = Vec::with_capacity(ranges.len() * 2 + 1);
    let mut total = 0u64;
    for (i, &(from, to)) in ranges.iter().enumerate() {
        // The CRLF before a delimiter belongs to the delimiter, so every part but the first
        // starts with one.
        let lead = if i == 0 { "" } else { "\r\n" };
        let head = format!(
            "{lead}--{boundary}\r\nContent-Type: {content_type}\r\n\
             Content-Range: bytes {from}-{to}/{len}\r\n\r\n"
        );
        let n = to.saturating_sub(from).saturating_add(1);
        total = total.saturating_add(head.len() as u64).saturating_add(n);
        parts.push(Part::Text(head.into_bytes()));
        parts.push(Part::Stretch { from, len: n });
    }
    let tail = format!("\r\n--{boundary}--\r\n");
    total = total.saturating_add(tail.len() as u64);
    parts.push(Part::Text(tail.into_bytes()));
    (parts, total)
}
