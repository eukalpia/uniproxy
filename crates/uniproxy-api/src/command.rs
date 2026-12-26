//! The parsed form of a command line. Parsing never touches live state; `execute` (in `exec`)
//! applies a `Command` to a `Backend`.

use std::fmt;
use std::net::IpAddr;

use crate::keywords;
use crate::level::Level;
use crate::quic::QuicQuery;
use crate::sess::SessQuery;
pub use crate::trust::FileKind;

/// One command on a CA or CRL file. `add` appends the payload to the content (`add ssl ca-file`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrustOp {
    Show { file: Option<String> },
    New(String),
    Set { file: String, payload: Secret, add: bool },
    Commit(String),
    Abort(String),
    Del(String),
}

impl TrustOp {
    pub fn verb(&self) -> &'static str {
        match self {
            TrustOp::Show { .. } => "show",
            TrustOp::New(_) => "new",
            TrustOp::Set { add: false, .. } => "set",
            TrustOp::Set { add: true, .. } => "add",
            TrustOp::Commit(_) => "commit",
            TrustOp::Abort(_) => "abort",
            TrustOp::Del(_) => "del",
        }
    }
}

/// Text that may hold a private key. It is never printed: `Debug` shows only its size.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret(pub String);

impl From<&str> for Secret {
    fn from(s: &str) -> Secret {
        Secret(s.to_string())
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "<{} bytes withheld>", self.0.len())
    }
}

/// Output format selected by the `typed` / `json` keyword.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Format {
    #[default]
    Default,
    Typed,
    Json,
}

/// Options of `show info [typed|json] [float] [desc]`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct InfoOpts {
    pub format: Format,
    pub float: bool,
    pub desc: bool,
}

/// `<iid>|<proxy> <type> <sid>` selector of `show stat`. `kind_mask` is HAProxy's ORed type
/// selector (1 frontend, 2 backend, 4 server, -1 everything); `sid` -1 selects all.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatTarget {
    pub proxy: String,
    pub kind_mask: i32,
    pub sid: i64,
}

/// Options of `show stat ...`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct StatOpts {
    pub format: Format,
    pub target: Option<StatTarget>,
    pub domain: Option<String>,
    pub up: bool,
    pub no_maint: bool,
    pub desc: bool,
}

/// `data.<type> <operator> <value>` filter of `show table` / `clear table`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataFilter {
    pub data_type: String,
    pub op: String,
    pub value: String,
}

/// Which entry of a table is meant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TableKey {
    /// `key <key>`, as it is typed.
    Key(String),
    /// `ptr <0x...>`, as `show table` prints it at the beginning of a line.
    Ptr(u64),
}

impl From<&str> for TableKey {
    fn from(key: &str) -> TableKey {
        TableKey::Key(key.to_owned())
    }
}

/// `show table [<name> [filters] [key <key> | ptr <ptr>]]`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TableQuery {
    pub name: Option<String>,
    pub filters: Vec<DataFilter>,
    pub key: Option<TableKey>,
}

/// `<backend>/<server>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerRef {
    pub backend: String,
    pub server: String,
}

/// Administrative state of a server (`set server ... state`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdminState {
    Ready,
    Drain,
    Maint,
}

/// Health state forced with `set server ... health`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HealthState {
    Up,
    Stopping,
    Down,
}

/// A weight change. `Absolute` is 0..=256; `Percent` is relative to the initial weight.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Weight {
    Absolute(u32),
    Percent(u32),
}

/// Server-scoped control commands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerCmd {
    /// `set server <b>/<s> state ...`, and `enable server` / `disable server`.
    State {
        target: ServerRef,
        state: AdminState,
    },
    /// `set server <b>/<s> weight ...` and the deprecated `set weight`.
    Weight { target: ServerRef, weight: Weight },
    /// `set server <b>/<s> addr <ip> [port <p>]`.
    Addr {
        target: ServerRef,
        addr: String,
        port: Option<u16>,
    },
    /// `set server <b>/<s> health up|stopping|down`.
    Health {
        target: ServerRef,
        state: HealthState,
    },
    /// `set server <b>/<s> agent up|down`.
    Agent { target: ServerRef, up: bool },
    /// `set server <b>/<s> check-addr <ip> [port <p>]` and `check-port <p>`.
    CheckPlace { target: ServerRef, addr: Option<IpAddr>, port: Option<u16> },
    /// `set server <b>/<s> agent-addr <ip> [port <p>]` and `agent-port <p>`.
    AgentPlace { target: ServerRef, addr: Option<IpAddr>, port: Option<u16> },
    /// `set server <b>/<s> agent-send <text>`.
    AgentSend { target: ServerRef, text: String },
    /// `enable health` / `disable health`.
    HealthCheck { target: ServerRef, enabled: bool },
    /// `enable agent` / `disable agent`.
    AgentCheck { target: ServerRef, enabled: bool },
    /// `set maxconn server <b>/<s> <value>`.
    Maxconn { target: ServerRef, value: u32 },
    /// `get weight <b>/<s>`.
    GetWeight { target: ServerRef },
    /// `shutdown sessions server <b>/<s>`.
    ShutdownSessions { target: ServerRef },
}

/// Backend-scoped control commands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BackendCmd {
    Publish(String),
    Unpublish(String),
    /// `enable dynamic-cookie backend <backend>`.
    EnableDynamicCookie(String),
    /// `disable dynamic-cookie backend <backend>`.
    DisableDynamicCookie(String),
    /// `set dynamic-cookie-key backend <backend> <key>`.
    SetDynamicCookieKey { backend: String, key: String },
}

impl BackendCmd {
    /// The command's name, as the keyword table has it.
    pub fn keyword(&self) -> &'static str {
        match self {
            BackendCmd::Publish(_) => "publish backend",
            BackendCmd::Unpublish(_) => "unpublish backend",
            BackendCmd::EnableDynamicCookie(_) => "enable dynamic-cookie",
            BackendCmd::DisableDynamicCookie(_) => "disable dynamic-cookie",
            BackendCmd::SetDynamicCookieKey { .. } => "set dynamic-cookie-key",
        }
    }
}

/// Frontend-scoped control commands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FrontendCmd {
    Enable(String),
    Disable(String),
    Maxconn { name: String, value: u32 },
    Shutdown(String),
}

/// Scope of `clear counters`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum CounterScope {
    /// `clear counters`.
    #[default]
    Default,
    /// `clear counters all`.
    All,
    /// `clear counters server <b>/<s> [force]`.
    Server { server: ServerRef, force: bool },
}

/// Which namespace a map/ACL command addresses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MapKind {
    Map,
    Acl,
}

impl MapKind {
    pub(crate) fn name(self) -> &'static str {
        match self {
            MapKind::Map => "map",
            MapKind::Acl => "acl",
        }
    }
}

/// An entry, named by its key or by the number that `show map` gives it (`#0x…`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MapEntry {
    Key(String),
    Id(u64),
}

/// Map and ACL commands. `version` is one that `prepare` has created; without, it is the one
/// in use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MapCmd {
    /// `show map|acl`: which ones there are.
    List { kind: MapKind },
    /// `show map|acl [@<ver>] <name>`.
    Show { kind: MapKind, version: Option<u32>, name: String },
    /// `get map|acl <name> <value>`: what `value` matches.
    Get { kind: MapKind, name: String, value: String },
    /// `add map|acl [@<ver>] <name> <key> [<value>]`, or a payload with an entry on each line.
    Add { kind: MapKind, version: Option<u32>, name: String, entries: Vec<(String, String)> },
    /// `del map|acl <name> <key>|#<ref>`.
    Del { kind: MapKind, name: String, entry: MapEntry },
    /// `set map <name> <key>|#<ref> <value>`.
    Set { name: String, entry: MapEntry, value: String },
    /// `clear map|acl [@<ver>] <name>`.
    Clear { kind: MapKind, version: Option<u32>, name: String },
    /// `prepare map|acl <name>`.
    Prepare { kind: MapKind, name: String },
    /// `commit map|acl @<ver> <name>`.
    Commit { kind: MapKind, version: u32, name: String },
}

/// Settings of `set rate-limit`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RateLimit {
    ConnectionsGlobal,
    HttpCompressionGlobal,
    SessionsGlobal,
    SslSessionsGlobal,
}

/// `set severity-output`: how the feedback of a command is prefixed (`[ERR]: ` or `[3]: `).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Severity {
    #[default]
    None,
    Number,
    String,
}

/// How a connection goes on after a line of commands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PromptMode {
    /// `n`: it ends.
    NonInteractive,
    /// `i`: more lines may come, and there is no prompt.
    Interactive,
    /// `p`: more lines may come, each after a prompt.
    Prompt,
}

/// `prompt [n|i|p|timed]*`. Without a mode it switches between `n` and `p`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PromptChange {
    pub mode: Option<PromptMode>,
    /// Shows the uptime in the prompt, or no more.
    pub timed: bool,
}

/// One parsed command. Anything that is not understood is still a `Command`: documented but
/// unimplemented commands are `Unsupported`, unknown words are `Unknown`, and malformed
/// arguments are `Invalid`, so a line's other commands still run, as in HAProxy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    Help(Option<String>),
    Prompt(PromptChange),
    PromptHelp,
    Quit,
    /// `auth <token>`: opens a command socket that has a token. (HAProxy has none.)
    Auth(Secret),
    Echo(String),
    /// `expert-mode [on|off]`; `None` means no argument was given.
    ExpertMode(Option<bool>),
    /// `experimental-mode [on|off]`; `None` means no argument was given.
    ExperimentalMode(Option<bool>),
    /// `operator` or `user`: lowers the session level.
    SetLevel(Level),
    /// One of those that change the session, with `-` at its end: no empty line follows its (empty) answer.
    Glued(Box<Command>),
    ShowCliLevel,
    /// `show anon`: the anonymized mode of the session, and its key to operators.
    ShowAnon,
    /// `dump stats-file`: the counters of the frontends, backends and servers that have a guid.
    DumpStatsFile,
    /// `set anon on [key]` and `set anon off`.
    SetAnon { on: bool, key: Option<u32> },
    /// `set anon global-key <key>`: the key that `set anon on` uses without one; zero: none.
    SetAnonGlobalKey(u32),
    /// `get var <name>`: a process-wide variable (`proc.` names only).
    GetVar { name: String },
    /// `set var <name> fmt <text>`: sets a process-wide variable to a text. Experimental mode only.
    SetVar { name: String, text: String },
    /// `show cli sockets`.
    ShowCliSockets,
    /// `show libs`: the packages the program is built from.
    ShowLibs,
    /// `show filter classes|instances|instance ...`.
    ShowFilter(crate::filters::FilterQuery),
    /// `show version`: the version of the running program, one line.
    ShowVersion,
    /// `wait [-u] <delay> [<condition> [<args>]]`: the driver waits; see `WaitCondition`.
    Wait { delay: std::time::Duration, condition: Option<WaitCondition>, uninterruptible: bool },
    /// `wait -h`: the usage text.
    WaitHelp,
    /// `show schema json`: the schema of `show info json`.
    ShowSchemaJson,
    /// `show startup-logs`: the messages told before the process started serving.
    ShowStartupLogs,
    /// `show errors [<proxy>|-1] [request|response]`: the last bad messages.
    ShowErrors { proxy: Option<String>, side: Option<ErrorSide> },
    /// `show events [-0hnrswu]* [<ring>]`: the lines of the rings of the log.
    ShowEvents(EventsOptions),
    /// `set timeout cli <seconds>`: the session's own idle limit.
    SetTimeoutCli(u32),
    /// `set severity-output none|number|string`.
    SetSeverity(Severity),
    ShowInfo(InfoOpts),
    ShowStat(StatOpts),
    ShowServersState {
        backend: Option<String>,
    },
    /// `show servers conn [<backend>]`.
    ShowServersConn {
        backend: Option<String>,
    },
    ShowBackend,
    /// `show sess [<id> | all] [<options>]`: the open connections, or some of them.
    ShowSess(SessQuery),
    ShowSessHelp,
    /// `show quic [<format>] [<filter>]`: the QUIC connections of clients.
    ShowQuic(QuicQuery),
    ShowQuicHelp,
    /// `show activity [-1 | 0 | <thread>]`. Only the aggregate is available (`thread` is -1 or 0).
    ShowActivity {
        thread: Option<i64>,
    },
    ShowThreads,
    /// `trace [<source> [<statement>]*]`: the words after it.
    Trace(Vec<String>),
    /// `show trace [<source>]`.
    ShowTrace(Option<String>),
    /// `show cache`.
    ShowCache,
    /// `clear cache [<site>]`: forgets what is in the response caches, or in that of one site. HAProxy
    /// has no such command.
    ClearCache {
        site: Option<String>,
    },
    /// `show env [<name>]`.
    ShowEnv {
        name: Option<String>,
    },
    /// `show resolvers [<id>]`.
    ShowResolvers {
        id: Option<String>,
    },
    ShowTable(TableQuery),
    /// `show peers [dict|-] [<section>]`.
    ShowPeers {
        dict: bool,
        section: Option<String>,
    },
    /// `show vrrp [<section>]`: the addresses that are shared with other machines. (HAProxy has none.)
    ShowVrrp {
        section: Option<String>,
    },
    ClearTable {
        name: String,
        filters: Vec<DataFilter>,
        key: Option<TableKey>,
    },
    SetTable {
        name: String,
        key: TableKey,
        data: Vec<(String, String)>,
    },
    ClearCounters(CounterScope),
    Map(MapCmd),
    Server(ServerCmd),
    /// Servers that come and go.
    Roster(crate::roster::RosterCmd),
    Frontend(FrontendCmd),
    /// `publish backend` and `unpublish backend`.
    Backend(BackendCmd),
    MaxconnGlobal(u32),
    RateLimit {
        setting: RateLimit,
        value: u32,
    },
    /// `shutdown session <id>`: ends the connection with that id, as `show sess` names it.
    ShutdownSession {
        id: u64,
    },
    ShowSslCert {
        file: Option<String>,
    },
    ShowSslCrtList {
        file: Option<String>,
        names_only: bool,
    },
    /// `add ssl crt-list <file> <certificate>`, or with a payload: `line` is that one line.
    AddSslCrtList {
        file: String,
        line: String,
    },
    /// `del ssl crt-list <file> <certfile[:line]>`.
    DelSslCrtList {
        file: String,
        spec: String,
    },
    /// `show ssl sni [-f <frontend>] [-A] [-t <offset>]`: every name that the crt-list lines give; with `expired`
    /// only those whose certificate is, or will be after that time.
    ShowSslSni { frontend: Option<String>, expired: Option<std::time::Duration> },
    /// `show ssl ocsp-response [text|base64] [<id|path>]`.
    ShowSslOcspResponse {
        format: crate::ocsp::OcspFormat,
        target: Option<String>,
    },
    /// `show ssl ocsp-updates`.
    ShowSslOcspUpdates,
    /// `acme status`.
    AcmeStatus,
    /// `acme renew <certificate>`.
    AcmeRenew { cert: String },
    /// `acme challenge_ready <certificate> domain <domain>`.
    AcmeChallengeReady { cert: String, domain: String },
    /// `set ssl ocsp-response <base64 | payload>`: a DER OCSP response, in base64.
    SetSslOcspResponse {
        response: String,
    },
    /// `update ssl ocsp-response <certfile>`: asks the responder of the certificate for a new response.
    UpdateSslOcspResponse {
        file: String,
    },
    /// `show ssl jwt`: the certificates that tokens are checked with.
    ShowSslJwt,
    /// `add ssl jwt <file>`, and with `on: false` `del ssl jwt <file>`.
    SetSslJwt {
        file: String,
        on: bool,
    },
    /// `new ssl cert <file>`: an empty store entry, not served until it has a certificate.
    NewSslCert {
        file: String,
    },
    /// `set ssl cert <file> <<`: a PEM with the chain and the private key of the new certificate.
    SetSslCert {
        file: String,
        payload: Secret,
    },
    CommitSslCert {
        file: String,
    },
    AbortSslCert {
        file: String,
    },
    DelSslCert {
        file: String,
    },
    /// `show|new|set|add|commit|abort|del ssl ca-file` and the same for `crl-file`.
    TrustFile {
        kind: FileKind,
        op: TrustOp,
    },
    /// A documented command this runtime does not implement. `name` is the command as written,
    /// up to its literal words (for example `"show threads"`).
    Unsupported {
        name: String,
    },
    /// A word sequence that matches no documented command.
    Unknown {
        words: Vec<String>,
    },
    /// A documented command with malformed arguments; `message` is the HAProxy-style reply.
    Invalid {
        message: String,
    },
}

impl Command {
    /// The documented keyword this command is an instance of, used for permission checks.
    /// `None` for `Unknown`, `Invalid` and `Auth`, which need no permission.
    pub fn keyword(&self) -> Option<String> {
        use MapKind::{Acl, Map};
        let k = match self {
            Command::Help(_) => "help",
            Command::Prompt(_) | Command::PromptHelp => "prompt",
            Command::Auth(_) => return None,
            Command::Glued(of) => return of.keyword(),
            Command::Quit => "quit",
            Command::Echo(_) => "echo",
            Command::ExpertMode(_) => "expert-mode",
            Command::ExperimentalMode(_) => "experimental-mode",
            Command::SetLevel(Level::Operator) => "operator",
            Command::SetLevel(_) => "user",
            Command::ShowCliLevel => "show cli level",
            Command::ShowAnon => "show anon",
            Command::DumpStatsFile => "dump stats-file",
            Command::SetAnon { .. } => "set anon",
            Command::SetAnonGlobalKey(_) => "set anon global-key",
            Command::GetVar { .. } => "get var",
            Command::SetVar { .. } => "set var",
            Command::ShowCliSockets => "show cli sockets",
            Command::ShowLibs => "show libs",
            Command::ShowFilter(_) => "show filter",
            Command::ShowVersion => "show version",
            Command::ShowStartupLogs => "show startup-logs",
            Command::ShowSchemaJson => "show schema json",
            Command::Wait { .. } | Command::WaitHelp => "wait",
            Command::ShowErrors { .. } => "show errors",
            Command::ShowEvents(_) => "show events",
            Command::SetTimeoutCli(_) => "set timeout cli",
            Command::SetSeverity(_) => "set severity-output",
            Command::ShowInfo(_) => "show info",
            Command::ShowStat(_) => "show stat",
            Command::ShowServersState { .. } => "show servers state",
            Command::ShowServersConn { .. } => "show servers conn",
            Command::ShowBackend => "show backend",
            Command::ShowSess(_) | Command::ShowSessHelp => "show sess",
            Command::ShowQuic(_) | Command::ShowQuicHelp => "show quic",
            Command::ShowActivity { .. } => "show activity",
            Command::ShowResolvers { .. } => "show resolvers",
            Command::ShowThreads => "show threads",
            Command::Trace(_) => "trace",
            Command::ShowTrace(_) => "show trace",
            Command::ShowCache => "show cache",
            Command::ClearCache { .. } => "clear cache",
            Command::ShowEnv { .. } => "show env",
            Command::ShowTable(_) => "show table",
            Command::ShowPeers { .. } => "show peers",
            Command::ShowVrrp { .. } => "show vrrp",
            Command::ClearTable { .. } => "clear table",
            Command::SetTable { .. } => "set table",
            Command::ClearCounters(CounterScope::Default) => "clear counters",
            Command::ClearCounters(CounterScope::All) => "clear counters all",
            Command::ClearCounters(CounterScope::Server { .. }) => "clear counters server",
            Command::Map(m) => match m {
                MapCmd::List { kind: Map } | MapCmd::Show { kind: Map, .. } => "show map",
                MapCmd::List { kind: Acl } | MapCmd::Show { kind: Acl, .. } => "show acl",
                MapCmd::Get { kind: Map, .. } => "get map",
                MapCmd::Get { kind: Acl, .. } => "get acl",
                MapCmd::Add { kind: Map, .. } => "add map",
                MapCmd::Add { kind: Acl, .. } => "add acl",
                MapCmd::Del { kind: Map, .. } => "del map",
                MapCmd::Del { kind: Acl, .. } => "del acl",
                MapCmd::Set { .. } => "set map",
                MapCmd::Clear { kind: Map, .. } => "clear map",
                MapCmd::Clear { kind: Acl, .. } => "clear acl",
                MapCmd::Prepare { kind: Map, .. } => "prepare map",
                MapCmd::Prepare { kind: Acl, .. } => "prepare acl",
                MapCmd::Commit { kind: Map, .. } => "commit map",
                MapCmd::Commit { kind: Acl, .. } => "commit acl",
            },
            Command::Server(s) => match s {
                ServerCmd::State { .. }
                | ServerCmd::Weight { .. }
                | ServerCmd::Addr { .. }
                | ServerCmd::Health { .. }
                | ServerCmd::CheckPlace { .. }
                | ServerCmd::AgentPlace { .. }
                | ServerCmd::AgentSend { .. }
                | ServerCmd::Agent { .. } => "set server",
                ServerCmd::HealthCheck { .. } => "disable health",
                ServerCmd::AgentCheck { .. } => "disable agent",
                ServerCmd::Maxconn { .. } => "set maxconn server",
                ServerCmd::GetWeight { .. } => "get weight",
                ServerCmd::ShutdownSessions { .. } => "shutdown sessions server",
            },
            Command::Roster(r) => r.keyword(),
            Command::Frontend(f) => match f {
                FrontendCmd::Enable(_) => "enable frontend",
                FrontendCmd::Disable(_) => "disable frontend",
                FrontendCmd::Maxconn { .. } => "set maxconn frontend",
                FrontendCmd::Shutdown(_) => "shutdown frontend",
            },
            Command::Backend(b) => b.keyword(),
            Command::MaxconnGlobal(_) => "set maxconn global",
            Command::RateLimit { .. } => "set rate-limit",
            Command::ShutdownSession { .. } => "shutdown session",
            Command::ShowSslCert { .. } => "show ssl cert",
            Command::ShowSslCrtList { .. } => "show ssl crt-list",
            Command::ShowSslJwt => "show ssl jwt",
            Command::SetSslJwt { on: true, .. } => "add ssl jwt",
            Command::SetSslJwt { on: false, .. } => "del ssl jwt",
            Command::AddSslCrtList { .. } => "add ssl crt-list",
            Command::DelSslCrtList { .. } => "del ssl crt-list",
            Command::ShowSslSni { .. } => "show ssl sni",
            Command::ShowSslOcspResponse { .. } => "show ssl ocsp-response",
            Command::ShowSslOcspUpdates => "show ssl ocsp-updates",
            Command::AcmeStatus => "acme status",
            Command::AcmeRenew { .. } => "acme renew",
            Command::AcmeChallengeReady { .. } => "acme challenge_ready",
            Command::SetSslOcspResponse { .. } => "set ssl ocsp-response",
            Command::UpdateSslOcspResponse { .. } => "update ssl ocsp-response",
            Command::NewSslCert { .. } => "new ssl cert",
            Command::SetSslCert { .. } => "set ssl cert",
            Command::CommitSslCert { .. } => "commit ssl cert",
            Command::AbortSslCert { .. } => "abort ssl cert",
            Command::DelSslCert { .. } => "del ssl cert",
            Command::TrustFile { kind, op } => return Some(format!("{} ssl {}", op.verb(), kind.word())),
            Command::Unsupported { name } => return Some(name.clone()),
            Command::Unknown { .. } | Command::Invalid { .. } => return None,
        };
        Some(k.to_string())
    }

    /// The level a session needs to run this command. Unknown and invalid commands need `User`
    /// (they only produce an error text).
    pub fn required_level(&self) -> Level {
        match self.keyword() {
            Some(k) => keywords::level_of(&k).unwrap_or(Level::Admin),
            None => Level::User,
        }
    }
}

/// Which bad message `show errors` reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorSide {
    Request,
    Response,
}

/// What `wait` waits for. The wait succeeds as soon as the condition holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WaitCondition {
    /// The server is in maintenance and has no connection left.
    SrvRemovable(ServerRef),
    /// The server's name is free.
    SrvUnknown(ServerRef),
    /// The backend can be removed.
    BeRemovable(String),
    /// The backend's name is free.
    BeUnknown(String),
}

/// The options of `show events`: the ring, and the flags of HAProxy's `-0`, `-n`, `-s` and the rest.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct EventsOptions {
    /// The ring to dump. `None`: list the rings.
    pub ring: Option<String>,
    /// `-0`: the lines end with a NUL.
    pub nul: bool,
    /// `-n`: only what is new.
    pub seek_new: bool,
    /// `-w` or `-u`: wait for new lines, on a command socket.
    pub wait: bool,
    /// `-s`: sanitize the output.
    pub sanitize: bool,
    /// `-h`.
    pub help: bool,
}
