//! Room for the header fields of a message while it is parsed.

use uniproxy_h1::{Header, Limits};

/// Nearly every message has fewer lines.
const USUAL: usize = 24;

/// On the stack, as long as there are not unusually many: it is filled for each message, and is a
/// part of the state of every request, so it is not larger than it has to be.
pub(crate) struct Room<'b> {
    few: [Header<'b>; USUAL],
    many: Vec<Header<'b>>,
}

impl<'b> Room<'b> {
    /// For the message `head` from outside, which may have as many as `limits` say.
    pub(crate) fn within(head: &[u8], limits: &Limits) -> Room<'b> {
        Room::of(lines(head).min(limits.max_headers))
    }

    /// For a message that was made here: it is not refused, whatever the rules have added to it. The
    /// limits for what clients send do not apply: a redirect to a long path is longer than 8 KiB too.
    pub(crate) fn for_own(message: &[u8]) -> (Room<'b>, Limits) {
        let head = memchr::memmem::find(message, b"\r\n\r\n").map_or(message, |end| &message[..end]);
        let max_headers = lines(head).max(1);
        let limits = Limits {
            max_head_bytes: usize::MAX,
            max_headers,
            max_target_len: usize::MAX,
            max_header_name_len: usize::MAX,
            max_header_value_len: usize::MAX,
        };
        (Room::of(max_headers), limits)
    }

    pub(crate) fn new() -> Room<'b> {
        Room::of(0)
    }

    fn of(most: usize) -> Room<'b> {
        let many = if most > USUAL { vec![Header::default(); most] } else { Vec::new() };
        Room { few: [Header::default(); USUAL], many }
    }

    pub(crate) fn get(&mut self) -> &mut [Header<'b>] {
        if self.many.is_empty() { &mut self.few } else { &mut self.many }
    }

    /// The fields of a message that is made here.
    pub(crate) fn hold(&mut self, fields: impl Iterator<Item = Header<'b>>) -> &[Header<'b>] {
        let mut n = 0;
        for field in fields {
            match self.few.get_mut(n) {
                Some(place) if self.many.is_empty() => *place = field,
                _ => {
                    if self.many.is_empty() {
                        self.many.extend_from_slice(&self.few);
                    }
                    self.many.push(field);
                }
            }
            n += 1;
        }
        if self.many.is_empty() { &self.few[..n] } else { &self.many }
    }
}

/// There are fewer fields than lines.
fn lines(head: &[u8]) -> usize {
    memchr::memchr_iter(b'\n', head).count()
}

#[cfg(test)]
mod tests {
    use super::*;
    use uniproxy_h1::{H1Error, Status, parse_request};

    #[test]
    fn it_holds_all_fields() {
        let names: Vec<String> = (0..100).map(|n| n.to_string()).collect();
        for n in [0, 1, USUAL - 1, USUAL, USUAL + 1, 100] {
            let fields = || names[..n].iter().map(|name| Header { name: name.as_bytes(), value: b"x" });
            assert!(Room::new().hold(fields()).iter().map(|h| h.name).eq(fields().map(|h| h.name)), "{n}");
        }
    }

    #[test]
    fn an_own_message_passes_with_all_its_fields() {
        for n in [1, 2, USUAL - 1, USUAL, USUAL + 1, 5000] {
            let more: String = (1..n).map(|i| format!("x-{i}: y\r\n")).collect();
            let message = format!("GET / HTTP/1.1\r\nhost: a\r\n{more}\r\nbody\n\n\n");
            let (mut room, limits) = Room::for_own(message.as_bytes());
            let Ok(Status::Complete { value, .. }) = parse_request(message.as_bytes(), &limits, room.get()) else { panic!("{n}") };
            assert_eq!(value.headers.len(), n);
        }
    }

    #[test]
    fn a_message_from_outside_has_the_room_of_the_limits() {
        for most in [1, USUAL, 101, 32_767] {
            for n in [1, USUAL - 1, USUAL, USUAL + 1, 101, 102] {
                let message = format!("GET / HTTP/1.1\r\nhost: a\r\n{}\r\n", "x: y\r\n".repeat(n - 1));
                let limits = Limits { max_headers: most, ..Limits::default() };
                let got = parse_request(message.as_bytes(), &limits, Room::within(message.as_bytes(), &limits).get()).map(|s| match s {
                    Status::Complete { value, .. } => value.headers.len(),
                    Status::Partial => 0,
                });
                assert_eq!(got, if n <= most { Ok(n) } else { Err(H1Error::TooManyHeaders) }, "{n} of {most}");
            }
        }
    }
}
