//! Room for the header fields of a message while it is parsed.

use uniproxy_h1::{Header, Limits};

/// What HAProxy takes without `tune.http.maxhdr`, and we without `limits.max_header_fields`.
const USUAL: usize = 101;

/// On the stack, as long as there are not unusually many.
pub(crate) struct Room<'b> {
    few: [Header<'b>; USUAL],
    many: Vec<Header<'b>>,
}

impl<'b> Room<'b> {
    /// For a message from outside, which may have as many as `limits` say.
    pub(crate) fn within(limits: &Limits) -> Room<'b> {
        Room::of(limits.max_headers)
    }

    /// For a message that was made here: it is not refused, whatever the rules have added to it.
    pub(crate) fn for_own(message: &[u8]) -> (Room<'b>, Limits) {
        let head = memchr::memmem::find(message, b"\r\n\r\n").map_or(message, |end| &message[..end]);
        let max_headers = memchr::memchr_iter(b'\n', head).count().max(1);
        (Room::of(max_headers), Limits { max_head_bytes: usize::MAX, max_headers, ..Limits::default() })
    }

    fn of(most: usize) -> Room<'b> {
        let many = if most > USUAL { vec![Header::default(); most] } else { Vec::new() };
        Room { few: [Header::default(); USUAL], many }
    }

    pub(crate) fn get(&mut self) -> &mut [Header<'b>] {
        if self.many.is_empty() { &mut self.few } else { &mut self.many }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use uniproxy_h1::{Status, parse_request};

    #[test]
    fn an_own_message_passes_with_all_its_fields() {
        for n in [1, 2, 100, 101, 102, 5000] {
            let more: String = (1..n).map(|i| format!("x-{i}: y\r\n")).collect();
            let message = format!("GET / HTTP/1.1\r\nhost: a\r\n{more}\r\nbody\n\n\n");
            let (mut room, limits) = Room::for_own(message.as_bytes());
            let Ok(Status::Complete { value, .. }) = parse_request(message.as_bytes(), &limits, room.get()) else { panic!("{n}") };
            assert_eq!(value.headers.len(), n);
        }
    }

    #[test]
    fn a_message_from_outside_has_the_room_of_the_limits() {
        for n in [1, 101, 102, 32_767] {
            let mut room = Room::within(&Limits { max_headers: n, ..Limits::default() });
            assert_eq!(room.get().len(), n.max(USUAL));
        }
    }
}
