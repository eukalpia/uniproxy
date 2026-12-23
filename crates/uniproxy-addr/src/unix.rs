//! Names of unix sockets.

use std::collections::BTreeSet;
use std::fmt;
use std::path::Path;
use std::sync::Mutex;

/// The bytes that the name of a unix socket can have (`sun_path`, without the byte that ends a
/// path).
pub const MOST: usize = if cfg!(any(target_os = "linux", target_os = "android")) { 107 } else { 103 };

/// The name of a unix socket.
///
/// It is as small as a pointer and can be copied: connections carry it around. The names are
/// kept for as long as the process lives; there are only those of the configuration.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct UnixAddr {
    kind: Kind,
    name: &'static str,
}

/// How the system finds the socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    /// A file: `unix:/run/app.sock`.
    File,
    /// A name outside the file system (Linux), as most programs understand it: `abnsz:app`.
    Abstract,
    /// The same, filled up with zero bytes to the full length, as HAProxy's `abns@`: `abns:app`.
    Padded,
}

impl Kind {
    fn prefix(self) -> &'static str {
        match self {
            Kind::File => "unix:",
            Kind::Abstract => "abnsz:",
            Kind::Padded => "abns:",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BadUnixAddr {
    Empty,
    /// The path of a file does not begin with `/`.
    Relative,
    /// More than [`MOST`] bytes.
    TooLong,
    /// A space, a control character, a quote, a backslash or a comma: the name goes into logs and
    /// lists as it is.
    Character(char),
}

impl fmt::Display for BadUnixAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BadUnixAddr::Empty => write!(f, "a unix socket needs a name"),
            BadUnixAddr::Relative => write!(f, "the path of a unix socket begins with /"),
            BadUnixAddr::TooLong => write!(f, "the name of a unix socket has at most {MOST} bytes"),
            BadUnixAddr::Character(c) => write!(f, "the name of a unix socket cannot have {c:?}"),
        }
    }
}

impl std::error::Error for BadUnixAddr {}

static NAMES: Mutex<BTreeSet<&'static str>> = Mutex::new(BTreeSet::new());

impl UnixAddr {
    pub fn new(kind: Kind, name: &str) -> Result<UnixAddr, BadUnixAddr> {
        if name.is_empty() {
            return Err(BadUnixAddr::Empty);
        }
        if kind == Kind::File && !name.starts_with('/') {
            return Err(BadUnixAddr::Relative);
        }
        if name.len() > MOST {
            return Err(BadUnixAddr::TooLong);
        }
        let unfit = |c: char| c.is_whitespace() || c.is_control() || matches!(c, '"' | '\'' | '\\' | ',');
        if let Some(c) = name.chars().find(|c| unfit(*c)) {
            return Err(BadUnixAddr::Character(c));
        }
        let mut names = NAMES.lock().unwrap_or_else(|p| p.into_inner());
        let name = names.get(name).copied().unwrap_or_else(|| {
            let kept: &'static str = Box::leak(name.into());
            names.insert(kept);
            kept
        });
        Ok(UnixAddr { kind, name })
    }

    /// The address that the system tells: known only if somebody here has named it before. A
    /// stranger's name is not kept.
    pub fn known(kind: Kind, name: &str) -> Option<UnixAddr> {
        let names = NAMES.lock().unwrap_or_else(|p| p.into_inner());
        names.get(name).map(|name| UnixAddr { kind, name })
    }

    /// `None`: `s` does not say that it is a unix socket.
    pub fn parse(s: &str) -> Option<Result<UnixAddr, BadUnixAddr>> {
        [Kind::File, Kind::Abstract, Kind::Padded]
            .into_iter()
            .find_map(|kind| Some(UnixAddr::new(kind, s.strip_prefix(kind.prefix())?)))
    }

    pub fn kind(self) -> Kind {
        self.kind
    }

    pub fn name(self) -> &'static str {
        self.name
    }

    /// The file, if it is one.
    pub fn path(self) -> Option<&'static Path> {
        (self.kind == Kind::File).then(|| Path::new(self.name))
    }
}

impl fmt::Display for UnixAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}{}", self.kind.prefix(), self.name)
    }
}

impl fmt::Debug for UnixAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}
