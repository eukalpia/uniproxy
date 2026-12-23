//! What an application writes to its STDERR, for the operator (HAProxy `log-stderr`).

use uniproxy_rt::note;

/// The longest line told, and how many of them for one request. Clients can often make an
/// application complain.
const LINE: usize = 1024;
const LINES: u32 = 64;

/// The lines of one request.
#[derive(Default)]
pub(super) struct Stderr {
    line: Vec<u8>,
    told: u32,
}

impl Stderr {
    /// Takes the next bytes, and tells the lines that they end.
    pub fn add(&mut self, app: &str, bytes: &[u8]) {
        for piece in bytes.split_inclusive(|&b| b == b'\n') {
            let room = LINE.saturating_sub(self.line.len());
            self.line.extend(piece.iter().filter(|&&b| b != b'\n').take(room));
            if piece.ends_with(b"\n") {
                self.end(app);
            }
        }
    }

    /// The line is over, with or without a line break.
    pub fn end(&mut self, app: &str) {
        let line = std::mem::take(&mut self.line);
        if line.trim_ascii().is_empty() {
            return;
        }
        self.told += 1;
        match self.told {
            // As it is, it could move the cursor of a terminal or look like another line.
            ..=LINES => note!("FastCGI {app}: {}", String::from_utf8_lossy(&line).trim_ascii().replace(char::is_control, "?")),
            n if n == LINES + 1 => note!("FastCGI {app}: more lines for the same request are left out"),
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn told(pieces: &[&[u8]]) -> Vec<String> {
        uniproxy_rt::note::capture(|| {
            let mut err = Stderr::default();
            pieces.iter().for_each(|p| err.add("php", p));
            err.end("php");
        })
        .1
    }

    #[test]
    fn lines_are_put_together_and_made_harmless() {
        let lines = told(&[b"PHP War", b"ning: x\n\nsecond \x1b[2J\r\n", b"third"]);
        assert_eq!(
            lines,
            ["uniproxy: FastCGI php: PHP Warning: x\n", "uniproxy: FastCGI php: second ?[2J\n", "uniproxy: FastCGI php: third\n"]
        );
    }

    #[test]
    fn neither_a_line_nor_their_number_grows_without_end() {
        let long = told(&[&[b'x'; 5000]]);
        assert_eq!(long[0].len(), "uniproxy: FastCGI php: \n".len() + LINE);
        let many = told(&[&b"y\n".repeat(1000)]);
        assert_eq!(many.len(), LINES as usize + 1);
    }
}
