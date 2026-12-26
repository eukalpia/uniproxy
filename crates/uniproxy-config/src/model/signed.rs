//! `signed`: links that somebody has signed, and that end.

use std::path::PathBuf;

use super::secret::Secret;

/// The `signed` of a site or of a route.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignedUse {
    /// `off`: every request may come, also when the site says otherwise.
    Off,
    On(Signed),
}

/// Which signatures let a request through.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signed {
    /// The signature of any one of them is good.
    pub keys: Vec<LinkKey>,
    pub form: LinkForm,
}

/// A key, and its place in the file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkKey {
    pub source: KeySource,
    pub file: String,
    pub line: usize,
    pub col: usize,
}

impl LinkKey {
    pub const LONGEST: usize = 1024;
    /// A shorter one for HMAC can be found by trying.
    pub const SHORTEST: usize = 16;

    /// Whether `key` can be one, for HMAC or for MD5. The message does not show it.
    pub fn check(key: &[u8], hmac: bool) -> Result<(), String> {
        match key.len() {
            0 => Err("пустой ключ".into()),
            len if len > Self::LONGEST => Err(format!("ключ длиннее {} байт", Self::LONGEST)),
            len if hmac && len < Self::SHORTEST => Err(format!("ключ короче {} символов можно подобрать", Self::SHORTEST)),
            _ => Ok(()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeySource {
    Text(Secret),
    /// `file:<path>`: read when the configuration is loaded, without the end of the line.
    File(PathBuf),
}

/// What a signature looks like.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LinkForm {
    /// `<end>-<signature>` in one piece: HMAC-SHA256 of the address and the end.
    Hmac {
        place: LinkPlace,
        /// `prefix`: not the whole address is signed, but its first so many segments.
        prefix: Option<u8>,
        /// `client`: the address of the client is signed as well.
        client: bool,
    },
    /// As `secure_link` of nginx: MD5 of a text, and the end in a parameter of its own.
    Md5 { text: Vec<LinkText>, signature: String, expires: String },
}

/// Where the signature is. It is taken out before the request goes on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LinkPlace {
    /// The parameter of the query with this name.
    Query(String),
    /// The cookie with this name.
    Cookie(String),
    /// A segment of the path: relative links keep it.
    Path,
}

/// A piece of the text that is signed with MD5.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LinkText {
    Plain(String),
    /// `{expires}`: the end, as the link has it.
    Expires,
    /// `{uri}`: the path as `$uri` of nginx is, decoded.
    Uri,
    /// `{path}`: the path as it is in the link.
    Path,
    /// `{target}`: the path and what is left of the query without the signature.
    Target,
    /// `{host}`: in lower case, without the port.
    Host,
    /// `{client}`: the address of the client.
    Client,
    /// `{key}`
    Key,
}
