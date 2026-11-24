//! Rule data: phases, positions, errors, and the compiled form of each action.

use std::fmt;
use std::time::Duration;

use regex::bytes::Regex;
use uniproxy_acl::cond::{Condition, Expr};

use crate::edits::LogLevel;
use crate::logfmt::LogFmt;

/// Which rule list a rule belongs to. Each has its own action matrix column (4.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Phase {
    /// `http-request`.
    Request,
    /// `http-response`.
    Response,
    /// `http-after-response`.
    AfterResponse,
}

impl Phase {
    /// The configuration keyword, for messages.
    pub fn keyword(self) -> &'static str {
        match self {
            Phase::Request => "http-request",
            Phase::Response => "http-response",
            Phase::AfterResponse => "http-after-response",
        }
    }

    /// Index into the three-flag rows of the action matrix.
    pub(crate) fn column(self) -> usize {
        match self {
            Phase::Request => 0,
            Phase::Response => 1,
            Phase::AfterResponse => 2,
        }
    }

    /// Whether header and status actions edit the response (`http-response`, `http-after-response`).
    pub(crate) fn is_response(self) -> bool {
        self != Phase::Request
    }
}

/// Where a rule line came from. The HTTP layer owns the configuration reader and supplies these.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pos {
    pub file: String,
    pub line: u32,
}

impl fmt::Display for Pos {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.file, self.line)
    }
}

/// A rule error: where the line is, the byte offset inside that line, and the message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleError {
    pub pos: Pos,
    pub offset: usize,
    pub message: String,
}

impl fmt::Display for RuleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}, byte {}: {}", self.pos, self.offset, self.message)
    }
}

impl std::error::Error for RuleError {}

/// A compiled rule list for one phase.
pub struct RuleSet {
    pub(crate) phase: Phase,
    pub(crate) rules: Vec<Rule>,
    pub(crate) tarpit_delay: Duration,
}

impl RuleSet {
    pub fn phase(&self) -> Phase {
        self.phase
    }

    /// The number of rules (blank and comment lines are not rules).
    pub fn len(&self) -> usize {
        self.rules.len()
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// The time `tarpit` holds a request before answering. HAProxy takes it from `timeout
    /// tarpit`, or `timeout connect` when that is unset. Defaults to 5 seconds.
    pub fn with_tarpit_delay(mut self, delay: Duration) -> Self {
        self.tarpit_delay = delay;
        self
    }
}

impl fmt::Debug for RuleSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RuleSet")
            .field("phase", &self.phase)
            .field("rules", &self.rules.len())
            .finish()
    }
}

/// One rule: an optional condition and the action to run when it holds.
pub(crate) struct Rule {
    pub(crate) condition: Option<Condition>,
    pub(crate) action: Action,
}

/// What a rule does. Final actions end evaluation; the others record into `Edits`.
pub(crate) enum Action {
    /// `allow`: final, no reply.
    Allow,
    /// `deny`, `return`, `tarpit`: final, a reply.
    Reply(ReplySpec),
    /// `redirect`: final, a reply (unless `ignore-empty` skips it).
    Redirect(Redirect),
    /// `auth`: final, a 401 challenge.
    Auth {
        realm: String,
    },
    SetHeader {
        name: String,
        fmt: LogFmt,
    },
    AddHeader {
        name: String,
        fmt: LogFmt,
    },
    DelHeader(NameMatch),
    /// `replace-header` (whole value) or `replace-value` (each comma-separated value).
    ReplaceHeader {
        name: String,
        re: Regex,
        fmt: LogFmt,
        per_value: bool,
    },
    /// `set-path`, `set-pathq`, `set-query`, `set-uri`.
    SetUri {
        part: UriPart,
        fmt: LogFmt,
    },
    SetMethod(LogFmt),
    /// `replace-path`, `replace-pathq`, `replace-uri`.
    ReplaceUri {
        part: UriPart,
        re: Regex,
        fmt: LogFmt,
    },
    SetVar {
        name: String,
        conds: Vec<VarCond>,
        expr: Expr,
    },
    SetVarFmt {
        name: String,
        conds: Vec<VarCond>,
        fmt: LogFmt,
    },
    UnsetVar(String),
    SetLogLevel(LogLevel),
    SetStatus {
        code: u16,
        reason: Option<String>,
    },
    Capture {
        expr: Expr,
        len: usize,
    },
}

/// Which part of the request target a rewrite touches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UriPart {
    /// The path only.
    Path,
    /// The path and the query, without the `?`-separated scheme and authority.
    PathQ,
    /// The query only (`set-query`).
    Query,
    /// The whole target.
    Uri,
}

/// The name test of `del-header -m`.
pub(crate) enum NameMatch {
    Str(String),
    Beg(String),
    End(String),
    Sub(String),
    Reg(Regex),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReplyKind {
    Deny,
    Return,
    Tarpit,
}

/// The reply of `deny`, `return` and `tarpit`, before rendering.
pub(crate) struct ReplySpec {
    pub(crate) kind: ReplyKind,
    pub(crate) status: u16,
    pub(crate) content_type: Option<String>,
    pub(crate) payload: Payload,
    pub(crate) headers: Vec<(String, LogFmt)>,
}

pub(crate) enum Payload {
    /// `return` without a payload: an empty reply with the status only.
    None,
    /// `string` or `file`: bytes as they are.
    Raw(Vec<u8>),
    /// `lf-string` or `lf-file`: a log-format string.
    Fmt(LogFmt),
    /// `default-errorfiles`, `errorfile`, `errorfiles`: the HTTP layer's error pages.
    Error(ErrorPage),
}

/// An error page the HTTP layer resolves (the proxy's `errorfile`, or an `http-errors` section).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ErrorPage {
    /// The proxy's default error files.
    Default,
    /// A named file, from `errorfile <file>`.
    File(String),
    /// A named `http-errors` section, from `errorfiles <name>`.
    Named(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RedirectKind {
    Location,
    Prefix,
    Scheme,
}

pub(crate) struct Redirect {
    pub(crate) kind: RedirectKind,
    pub(crate) target: LogFmt,
    pub(crate) code: u16,
    pub(crate) drop_query: bool,
    pub(crate) append_slash: bool,
    pub(crate) keep_query: bool,
    pub(crate) ignore_empty: bool,
    pub(crate) cookies: Vec<Cookie>,
}

/// A `Set-Cookie` added by a redirect.
pub(crate) enum Cookie {
    /// `set-cookie NAME[=value]`, as written.
    Raw(Vec<u8>),
    /// `set-cookie-fmt <fmt>`.
    Fmt(LogFmt),
    /// `clear-cookie NAME[=]`: the same text with `; Max-Age=0`.
    Clear(Vec<u8>),
}

/// Conditions of `set-var(<name>,<cond>...)` (configuration.txt 7.3.1 `set-var`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum VarCond {
    Exists,
    NotExists,
    Empty,
    NotEmpty,
    Set,
    NotSet,
    Gt,
    Lt,
}
