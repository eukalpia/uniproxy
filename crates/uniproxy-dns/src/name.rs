//! Domain names in lowercase wire form.

use std::fmt;

/// A domain name in uncompressed wire form, lowercased, with the root label.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Name(Vec<u8>);

/// Error from [`Name::parse`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NameError {
    /// An empty label, such as `a..b`.
    EmptyLabel,
    /// A label longer than 63 bytes.
    LabelTooLong,
    /// The encoded name is longer than 255 bytes.
    NameTooLong,
    /// A character outside `[A-Za-z0-9-_]`.
    BadChar,
}

/// Longest encoded name (RFC 1035 section 2.3.4).
pub(crate) const MAX_NAME_WIRE: usize = 255;
/// Longest label (RFC 1035 section 2.3.4).
pub(crate) const MAX_LABEL: usize = 63;

impl Name {
    /// Parses a presentation-form host name such as `app.example.com.`.
    ///
    /// Labels may contain ASCII letters, digits, `-` and `_` (SRV labels start
    /// with `_`). The result is lowercased. A single trailing dot is optional.
    pub fn parse(s: &str) -> Result<Name, NameError> {
        let body = s.strip_suffix('.').unwrap_or(s);
        let mut wire = Vec::with_capacity(body.len() + 2);
        if !body.is_empty() {
            for label in body.split('.') {
                if label.is_empty() {
                    return Err(NameError::EmptyLabel);
                }
                if label.len() > MAX_LABEL {
                    return Err(NameError::LabelTooLong);
                }
                if !label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
                {
                    return Err(NameError::BadChar);
                }
                wire.push(label.len() as u8);
                wire.extend(label.bytes().map(|b| b.to_ascii_lowercase()));
            }
        }
        wire.push(0);
        if wire.len() > MAX_NAME_WIRE {
            return Err(NameError::NameTooLong);
        }
        Ok(Name(wire))
    }

    /// Wire bytes, including the terminating zero label.
    pub fn as_wire(&self) -> &[u8] {
        &self.0
    }

    /// Builds a name from wire bytes that were already validated.
    pub(crate) fn from_wire_unchecked(bytes: Vec<u8>) -> Name {
        Name(bytes)
    }

    /// The name without its first label. `None` for the root.
    pub fn parent(&self) -> Option<Name> {
        match self.0[0] {
            0 => None,
            len => Some(Name(self.0[1 + usize::from(len)..].to_vec())),
        }
    }

    /// Whether this name is `zone` or below it.
    pub fn is_in(&self, zone: &Name) -> bool {
        let mut at = Some(self.clone());
        while let Some(name) = at {
            if name == *zone {
                return true;
            }
            at = name.parent();
        }
        false
    }

    /// The labels without the root label.
    pub fn labels(&self) -> Vec<&[u8]> {
        let mut out = Vec::new();
        let mut i = 0;
        while self.0[i] != 0 {
            let len = self.0[i] as usize;
            out.push(&self.0[i + 1..i + 1 + len]);
            i += 1 + len;
        }
        out
    }
}

impl fmt::Display for Name {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let labels = self.labels();
        for (i, label) in labels.iter().enumerate() {
            if i > 0 {
                f.write_str(".")?;
            }
            for &b in *label {
                if b.is_ascii_graphic() && b != b'.' {
                    write!(f, "{}", b as char)?;
                } else {
                    write!(f, "\\{b:03}")?;
                }
            }
        }
        Ok(())
    }
}
