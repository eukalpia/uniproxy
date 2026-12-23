//! Forwarding of a ring to a syslog server: the `server` lines of a `ring` section.
//!
//! One thread per server reads the ring and writes the lines to a TCP connection, so that no
//! proxy thread waits for the network. The connection is made again after a pause when it
//! fails. The reader keeps its place: what was written to the ring meanwhile is sent then, as
//! much of it as the ring still has.

use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::ring::{Ring, RingReader};

/// How lines are framed on the connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Proto {
    /// One line per LF.
    Legacy,
    /// RFC 6587 octet counting: `<length> <line>`.
    OctetCount,
}

/// Where and how a ring forwards.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForwardSpec {
    /// The addresses tried in order.
    pub addrs: Vec<SocketAddr>,
    pub proto: Proto,
    /// `timeout connect`.
    pub connect_timeout: Duration,
    /// `timeout server`: a write that waits longer than this drops the connection.
    pub write_timeout: Duration,
}

/// Pause before the next connection attempt, after a failed attempt or a dropped connection.
pub const RECONNECT_PAUSE: Duration = Duration::from_secs(1);
/// Lines are sent in writes of about this many bytes.
const BATCH_BYTES: usize = 64 << 10;
/// How long the thread waits for a new line before it looks after the connection.
const IDLE_WAIT: Duration = Duration::from_secs(1);
/// A connection that was looked at so recently is taken to be open.
const FRESH: Duration = Duration::from_millis(100);

/// Starts the forwarding thread of `ring`. It runs until the process ends.
pub fn forward(ring: Arc<Ring>, spec: ForwardSpec) -> io::Result<JoinHandle<()>> {
    thread::Builder::new()
        .name(format!("ring-{}", ring.name()))
        .spawn(move || run(&ring, &spec))
}

fn run(ring: &Arc<Ring>, spec: &ForwardSpec) {
    let mut reader = ring.reader();
    let mut batch = Batch::default();
    loop {
        if let Some(mut stream) = connect(spec) {
            // The error only means the connection is gone; the next one is made after the pause.
            let _ = serve(&mut reader, &mut batch, &mut stream, spec.proto);
        }
        thread::sleep(RECONNECT_PAUSE);
    }
}

fn connect(spec: &ForwardSpec) -> Option<TcpStream> {
    for addr in &spec.addrs {
        let Ok(stream) = TcpStream::connect_timeout(addr, spec.connect_timeout) else {
            continue;
        };
        if stream.set_write_timeout(Some(spec.write_timeout)).is_err() {
            continue;
        }
        let _ = stream.set_nodelay(true);
        return Some(stream);
    }
    None
}

/// Writes the lines of the ring to `stream` until the connection ends. What is left in `batch`
/// then goes first on the next one.
fn serve(reader: &mut RingReader, batch: &mut Batch, stream: &mut TcpStream, proto: Proto) -> io::Result<()> {
    let mut seen_open = Instant::now();
    loop {
        if batch.is_empty() && reader.wait(IDLE_WAIT) {
            // Lines that were overwritten before they were sent are not sent.
            let (lines, _) = reader.next_batch(BATCH_BYTES);
            lines.iter().for_each(|line| batch.add(line, proto));
        }
        // A server that has closed takes a write without an error, and the lines are lost.
        if seen_open.elapsed() > FRESH {
            still_open(stream)?;
            seen_open = Instant::now();
        }
        batch.send(stream)?;
    }
}

/// An error if the server has closed the connection. What it says is thrown away.
fn still_open(stream: &mut TcpStream) -> io::Result<()> {
    stream.set_nonblocking(true)?;
    let mut said = [0u8; 1024];
    let mut open = Ok(());
    // A server that talks without a pause is open.
    for _ in 0..16 {
        match stream.read(&mut said) {
            Ok(0) => open = Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(_) => continue,
            Err(e) if matches!(e.kind(), io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock) => {}
            Err(e) => open = Err(e),
        }
        break;
    }
    stream.set_nonblocking(false)?;
    open
}

/// Framed lines on their way to the server.
#[derive(Default)]
struct Batch {
    bytes: Vec<u8>,
    /// Where each line ends in `bytes`.
    ends: Vec<usize>,
}

impl Batch {
    fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    fn add(&mut self, line: &[u8], proto: Proto) {
        match proto {
            Proto::Legacy => {
                // An LF ends the frame, so there is none inside.
                self.bytes.extend(line.iter().map(|b| if matches!(b, b'\n' | b'\r') { b' ' } else { *b }));
                self.bytes.push(b'\n');
            }
            Proto::OctetCount => {
                self.bytes.extend_from_slice(line.len().to_string().as_bytes());
                self.bytes.push(b' ');
                self.bytes.extend_from_slice(line);
            }
        }
        self.ends.push(self.bytes.len());
    }

    /// Sends everything. After an error the lines that were not sent whole are left.
    fn send(&mut self, to: &mut impl Write) -> io::Result<()> {
        let mut sent = 0;
        let done = loop {
            if sent == self.bytes.len() {
                break Ok(());
            }
            match to.write(&self.bytes[sent..]) {
                Ok(0) => break Err(io::ErrorKind::WriteZero.into()),
                Ok(n) => sent += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => break Err(e),
            }
        };
        let whole = self.ends.partition_point(|end| *end <= sent);
        let gone = whole.checked_sub(1).map_or(0, |last| self.ends[last]);
        self.bytes.drain(..gone);
        self.ends.drain(..whole);
        self.ends.iter_mut().for_each(|end| *end -= gone);
        done
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Takes so many bytes and then fails.
    struct Broken(Vec<u8>, usize);

    impl Write for Broken {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            let n = data.len().min(self.1 - self.0.len());
            if n == 0 {
                return Err(io::ErrorKind::BrokenPipe.into());
            }
            self.0.extend_from_slice(&data[..n]);
            Ok(n)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn a_line_that_was_cut_by_the_end_of_a_connection_is_sent_again_whole() {
        let mut batch = Batch::default();
        [&b"one"[..], b"two", b"three"].iter().for_each(|l| batch.add(l, Proto::Legacy));
        // "one\n" and a half of "two\n" get through.
        assert!(batch.send(&mut Broken(Vec::new(), 6)).is_err());
        let mut next = Vec::new();
        batch.send(&mut next).unwrap();
        assert_eq!(next, b"two\nthree\n");
        assert!(batch.is_empty() && batch.ends.is_empty());
    }

    #[test]
    fn a_line_break_inside_a_line_does_not_make_two_of_it() {
        let mut batch = Batch::default();
        batch.add(b"a\r\n<0>forged", Proto::Legacy);
        batch.add(b"a\nb", Proto::OctetCount);
        assert_eq!(batch.bytes, b"a  <0>forged\n3 a\nb");
    }
}
