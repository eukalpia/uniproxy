//! The `WWW-Authenticate` challenge (RFC 7235 quoted-string for the realm).

use crate::error::ConfigError;

/// A validated authentication realm.
///
/// Validation happens here, at config time. It refuses an empty realm and any control character
/// except HTAB, so CR and LF can never reach a header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Realm(String);

impl Realm {
    pub fn new(name: &str) -> Result<Self, ConfigError> {
        if name.is_empty() {
            return Err(ConfigError::general("realm must not be empty"));
        }
        if let Some(bad) = name.chars().find(|&c| c.is_control() && c != '\t') {
            let what = match bad {
                '\r' => "CR".to_string(),
                '\n' => "LF".to_string(),
                other => format!("control character U+{:04X}", other as u32),
            };
            return Err(ConfigError::general(format!(
                "realm must not contain {what}"
            )));
        }
        Ok(Self(name.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The `WWW-Authenticate` value for a 401 response, for example `Basic realm="Area"`.
///
/// Inside the quoted string, `"` and `\` are escaped with a backslash.
pub fn www_authenticate(realm: &Realm) -> String {
    let mut out = String::with_capacity(realm.0.len() + 16);
    out.push_str("Basic realm=\"");
    for c in realm.0.chars() {
        if c == '"' || c == '\\' {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('"');
    out
}
