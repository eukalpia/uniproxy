//! What the runtime API shows and changes of the crt-list lines. The program implements it (it
//! reads the files and builds the configurations); the API reaches it through [`ServedCerts`].

/// One row of `show ssl sni`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SniRow {
    /// `https/<file>:<line>` of the line that gives the name.
    pub place: String,
    /// The name, `*` for a default line.
    pub sni: String,
    /// The negative filters of the line, space-separated; empty when there are none.
    pub negative: String,
    /// `rsa`, `ecdsa` or another key algorithm of the certificate.
    pub kind: &'static str,
    /// The certificate file, as the line names it.
    pub filename: String,
    pub not_after: String,
    pub not_before: String,
}

/// The crt-list lines of one listener, as the runtime commands change them. The commands that name a
/// file of several listeners run on each of them and change all or none (see the admin API).
pub trait CrtControl: Send + Sync {
    /// The crt-list files that this listener's configuration names, in order.
    fn files(&self) -> Vec<String>;

    /// Whether `del` of `spec` in `file` would succeed; nothing changes.
    fn del_check(&self, file: &str, spec: &str) -> Result<(), String>;

    /// The lines of `file`, as `show ssl crt-list` prints them. With `numbered`, the file name of a
    /// line is followed by `:<line number>`. `None`: there is no such file.
    fn lines(&self, file: &str, numbered: bool) -> Option<Vec<String>>;

    /// `add ssl crt-list <file> <line>`: appends a line to a file, in memory. Returns the number the
    /// line took in the file.
    fn add(&self, file: &str, line: &str) -> Result<usize, String>;

    /// `del ssl crt-list <file> <certfile[:line]>`: removes the lines of a certificate in a file.
    /// Returns HAProxy's reply.
    fn del(&self, file: &str, spec: &str) -> Result<String, String>;

    /// Every name that the lines of the listener give, for `show ssl sni`.
    fn sni(&self) -> Vec<SniRow>;
}
