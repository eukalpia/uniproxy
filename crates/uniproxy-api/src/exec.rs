//! The executor: applies one parsed [`Command`] to a [`Backend`] on behalf of a [`Session`].
//!
//! The permission check runs first, using the table in `keywords` (see `Command::required_level`).
//! Replies follow HAProxy's texts: `Permission denied`, `No such backend.`, `No such server.`,
//! `Require 'backend/server'.`, and the `Unknown command` help.

use crate::backend::{Backend, TableEntry, TableValue, not_implemented};
use crate::command::{
    Command, CounterScope, DataFilter, FrontendCmd, MapCmd, MapKind, PromptMode, ServerCmd,
    ServerRef, StatOpts,
};
use crate::level::Level;
use crate::model::{DATA_TYPES, ProxyKind, StatRow, TableSummary};
use crate::render;

/// Per-connection state: the level the socket was opened with, the level the session has
/// lowered to (`operator` / `user`), and the modes the client switched on.
#[derive(Debug, Clone)]
pub struct Session {
    socket_level: Level,
    level: Level,
    expert: bool,
    experimental: bool,
    prompt: Option<PromptMode>,
}

impl Session {
    /// A session opened on a socket with the given level.
    pub fn new(socket_level: Level) -> Self {
        Session {
            socket_level,
            level: socket_level,
            expert: false,
            experimental: false,
            prompt: None,
        }
    }

    /// The current level (never above the socket's level).
    pub fn level(&self) -> Level {
        self.level
    }

    /// The level the socket was opened with.
    pub fn socket_level(&self) -> Level {
        self.socket_level
    }

    /// Whether `expert-mode on` is recorded.
    pub fn expert(&self) -> bool {
        self.expert
    }

    /// Whether `experimental-mode on` is recorded.
    pub fn experimental(&self) -> bool {
        self.experimental
    }

    /// The last prompt mode selected with `prompt`.
    pub fn prompt(&self) -> Option<PromptMode> {
        self.prompt
    }
}

/// The reply to one command.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Response {
    /// Text to send. Empty for commands that succeed silently.
    pub text: String,
    /// True when the reply is an error (the caller may use it for exit codes).
    pub error: bool,
    /// True when the connection must be closed after this reply (`quit`, or a non-interactive
    /// session that has finished its command).
    pub close: bool,
}

impl Response {
    fn ok(text: impl Into<String>) -> Self {
        Response {
            text: text.into(),
            error: false,
            close: false,
        }
    }

    fn err(text: impl Into<String>) -> Self {
        Response {
            text: text.into(),
            error: true,
            close: false,
        }
    }
}

const PERMISSION_DENIED: &str = "Permission denied\n";

/// Applies `cmd` to `backend` for `session`.
pub fn execute(cmd: &Command, session: &mut Session, backend: &mut dyn Backend) -> Response {
    match cmd {
        Command::Invalid { message } => return Response::err(message.clone()),
        Command::Unknown { words } => return Response::err(render::unknown_command(words)),
        _ => {}
    }
    if session.level < cmd.required_level() {
        return Response::err(PERMISSION_DENIED);
    }

    match cmd {
        Command::Help(topic) => Response::ok(render::render_help(session.level, topic.as_deref())),
        Command::Quit => Response {
            text: String::new(),
            error: false,
            close: true,
        },
        Command::Echo(text) => Response::ok(format!("{text}\n")),
        Command::Prompt(mode) => {
            session.prompt = *mode;
            Response::ok("")
        }
        Command::ExpertMode(v) => {
            session.expert = v.unwrap_or(!session.expert);
            Response::ok("")
        }
        Command::ExperimentalMode(v) => {
            session.experimental = v.unwrap_or(!session.experimental);
            Response::ok("")
        }
        Command::SetLevel(target) => {
            // Lowering is always allowed; raising is refused by the permission check above.
            session.level = *target;
            Response::ok("")
        }
        Command::ShowCliLevel => Response::ok(format!("{}\n", session.level.as_str())),

        Command::ShowInfo(opts) => {
            if opts.desc {
                return Response::err(not_implemented("show info desc"));
            }
            Response::ok(render::render_info(&backend.info(), opts.format))
        }
        Command::ShowStat(opts) => show_stat(opts, backend),
        Command::ShowServersState { backend: be } => {
            if let Some(name) = be
                && !backend.backend_names().iter().any(|n| n == name)
            {
                return Response::err("No such backend.\n");
            }
            let rows: Vec<_> = backend
                .servers()
                .into_iter()
                .filter(|s| be.as_ref().is_none_or(|name| &s.be_name == name))
                .collect();
            Response::ok(render::render_servers_state(&rows))
        }
        Command::ShowBackend => Response::ok(render::render_backends(&backend.backend_names())),
        Command::ShowActivity { thread } => match backend.activity() {
            None => Response::err(not_implemented("show activity")),
            Some(_) if thread.is_some_and(|t| t > 0) => {
                Response::err("Per-thread activity is not available.\n")
            }
            Some(a) => Response::ok(render::render_activity(&a)),
        },
        Command::ShowThreads => match backend.activity() {
            None => Response::err(not_implemented("show threads")),
            Some(a) => Response::ok(render::render_threads(&a)),
        },
        Command::ShowSess { .. } => Response::err(not_implemented("show sess")),

        Command::ShowTable(query) => show_table(query, session.level(), backend),
        Command::ClearTable { name, filters, key } => {
            clear_table(name, filters, key.as_deref(), backend)
        }
        Command::SetTable { name, key, data } => match backend.table(name) {
            None => Response::err("No such table\n"),
            Some(t) => match t.set(key, data) {
                Ok(()) => Response::ok(""),
                Err(e) => Response::err(with_newline(e)),
            },
        },

        Command::ClearCounters(scope) => {
            if let CounterScope::Server { server, .. } = scope
                && let Err(e) = lookup_server(backend, server)
            {
                return Response::err(e);
            }
            match backend.clear_counters(scope) {
                Ok(()) => Response::ok(""),
                Err(e) => Response::err(with_newline(e)),
            }
        }

        Command::Map(m) => map_command(m, backend),

        Command::Server(s) => server_command(s, backend),
        Command::Frontend(f) => frontend_command(f, backend),
        Command::MaxconnGlobal(v) => match backend.set_global_maxconn(*v) {
            Ok(()) => Response::ok(""),
            Err(e) => Response::err(with_newline(e)),
        },
        Command::RateLimit { setting, value } => match backend.set_rate_limit(*setting, *value) {
            Ok(()) => Response::ok(""),
            Err(e) => Response::err(with_newline(e)),
        },
        Command::ShutdownSession { id } => match backend.shutdown_session(id) {
            Ok(()) => Response::ok(""),
            Err(e) => Response::err(with_newline(e)),
        },

        // Certificate store operations live outside this core.
        Command::ShowSslCert { .. }
        | Command::ShowSslCrtList { .. }
        | Command::SetSslCert { .. }
        | Command::CommitSslCert { .. }
        | Command::AbortSslCert { .. } => Response::err(not_implemented(&cmd_name(cmd))),

        Command::Unsupported { name } => Response::err(not_implemented(name)),

        Command::Invalid { .. } | Command::Unknown { .. } => unreachable!("handled above"),
    }
}

fn cmd_name(cmd: &Command) -> String {
    cmd.keyword().unwrap_or_default()
}

fn with_newline(mut s: String) -> String {
    if !s.ends_with('\n') {
        s.push('\n');
    }
    s
}

/// Finds a server or returns the HAProxy message for why it cannot be found.
fn lookup_server<'a>(
    backend: &'a mut dyn Backend,
    target: &ServerRef,
) -> Result<&'a mut dyn crate::backend::ServerControl, String> {
    if !backend.backend_names().contains(&target.backend) {
        return Err("No such backend.\n".to_string());
    }
    backend
        .server(&target.backend, &target.server)
        .ok_or_else(|| "No such server.\n".to_string())
}

fn server_command(cmd: &ServerCmd, backend: &mut dyn Backend) -> Response {
    let target = match cmd {
        ServerCmd::State { target, .. }
        | ServerCmd::Weight { target, .. }
        | ServerCmd::Addr { target, .. }
        | ServerCmd::Health { target, .. }
        | ServerCmd::Agent { target, .. }
        | ServerCmd::HealthCheck { target, .. }
        | ServerCmd::AgentCheck { target, .. }
        | ServerCmd::Maxconn { target, .. }
        | ServerCmd::GetWeight { target }
        | ServerCmd::ShutdownSessions { target } => target,
    };
    let srv = match lookup_server(backend, target) {
        Ok(s) => s,
        Err(e) => return Response::err(e),
    };
    let result: Result<String, String> = match cmd {
        ServerCmd::State { state, .. } => srv.set_admin_state(*state).map(|()| String::new()),
        ServerCmd::Weight { weight, .. } => srv.set_weight(*weight).map(|()| String::new()),
        ServerCmd::Addr { addr, port, .. } => srv.set_addr(addr, *port).map(|()| String::new()),
        ServerCmd::Health { state, .. } => srv.set_health(*state).map(|()| String::new()),
        ServerCmd::Agent { up, .. } => srv.set_agent(*up).map(|()| String::new()),
        ServerCmd::HealthCheck { enabled, .. } => {
            srv.set_health_check(*enabled).map(|()| String::new())
        }
        ServerCmd::AgentCheck { enabled, .. } => {
            srv.set_agent_check(*enabled).map(|()| String::new())
        }
        ServerCmd::Maxconn { value, .. } => srv.set_maxconn(*value).map(|()| String::new()),
        ServerCmd::GetWeight { .. } => {
            let (uw, iw) = srv.weights();
            Ok(format!("{uw} (initial {iw})\n"))
        }
        ServerCmd::ShutdownSessions { .. } => srv.shutdown_sessions().map(|()| String::new()),
    };
    match result {
        Ok(text) => Response::ok(text),
        Err(e) => Response::err(with_newline(e)),
    }
}

fn frontend_command(cmd: &FrontendCmd, backend: &mut dyn Backend) -> Response {
    let name = match cmd {
        FrontendCmd::Enable(n)
        | FrontendCmd::Disable(n)
        | FrontendCmd::Shutdown(n)
        | FrontendCmd::Maxconn { name: n, .. } => n,
    };
    let Some(fe) = backend.frontend(name) else {
        return Response::err("No such frontend.\n");
    };
    let result = match cmd {
        FrontendCmd::Enable(_) => fe.set_enabled(true),
        FrontendCmd::Disable(_) => fe.set_enabled(false),
        FrontendCmd::Shutdown(_) => fe.shutdown(),
        FrontendCmd::Maxconn { value, .. } => fe.set_maxconn(*value),
    };
    match result {
        Ok(()) => Response::ok(""),
        Err(e) => Response::err(with_newline(e)),
    }
}

/// `show stat` with its selector and filters.
fn show_stat(opts: &StatOpts, backend: &mut dyn Backend) -> Response {
    if let Some(domain) = &opts.domain {
        return Response::err(not_implemented(&format!("show stat domain {domain}")));
    }
    if opts.desc {
        return Response::err(not_implemented("show stat desc"));
    }
    let rows: Vec<StatRow> = backend
        .stats()
        .into_iter()
        .filter(|row| selects(row, opts))
        .collect();
    Response::ok(render::render_stat(&rows, opts.format))
}

fn selects(row: &StatRow, opts: &StatOpts) -> bool {
    if let Some(t) = &opts.target {
        let proxy_ok = t.proxy == "-1"
            || t.proxy
                .parse::<i64>()
                .map_or_else(|_| row.cell("pxname") == t.proxy, |iid| iid == row.iid());
        let kind_ok = t.kind_mask == -1 || (t.kind_mask & row.kind.selector_bit()) != 0;
        let sid_ok = t.sid == -1 || t.sid == row.sid();
        if !(proxy_ok && kind_ok && sid_ok) {
            return false;
        }
    }
    if row.kind == ProxyKind::Server {
        let status = row.cell("status");
        if opts.up && !status.starts_with("UP") {
            return false;
        }
        if opts.no_maint && status.starts_with("MAINT") {
            return false;
        }
    }
    true
}

/// `show table`: the table list, or one table's header and entries. Users see the header and
/// the `contents not dumped` line only, as in HAProxy.
fn show_table(query: &crate::command::TableQuery, level: Level, backend: &mut dyn Backend) -> Response {
    let Some(name) = &query.name else {
        let mut out = String::new();
        for t in backend.tables() {
            out.push_str(&table_head(&t));
        }
        return Response::ok(out);
    };
    let Some(table) = backend.table(name) else {
        return Response::err("No such table\n");
    };
    let summary = table.summary();
    if let Err(e) = check_filters(&query.filters, &summary, "Filter entry") {
        return Response::err(e);
    }
    let mut out = table_head(&summary);
    if level < Level::Operator {
        out.push_str("# contents not dumped due to insufficient privileges\n");
        return Response::ok(out);
    }
    for entry in table.entries() {
        if query.key.as_ref().is_some_and(|k| *k != entry.key) {
            continue;
        }
        if filters_match(&entry.data, &query.filters) {
            out.push_str(&entry_line(&entry));
        }
    }
    Response::ok(out)
}

fn table_head(t: &TableSummary) -> String {
    format!("# table: {}, type: {}, size:{}, used:{}\n", t.name, t.key_type, t.size, t.used)
}

/// `<ptr>: key=<key> use=<n> exp=<ms> <type>=<value>...`, as HAProxy's dump prints it.
fn entry_line(e: &TableEntry) -> String {
    let mut line = format!("{}: key={} use={} exp={}", e.ptr, e.key, e.use_count, e.expire_ms);
    for v in &e.data {
        line.push_str(&format!(" {}={}", v.label, v.value));
    }
    line.push('\n');
    line
}

/// `name` or `name[index]` (HAProxy's spelling of an array element) to the name and index.
fn split_type(text: &str) -> Option<(&str, u32)> {
    match text.split_once('[') {
        None => Some((text, 0)),
        Some((name, rest)) => Some((name, rest.strip_suffix(']')?.parse().ok()?)),
    }
}

/// Checks each `data.<type> <op> <value>` filter: the type must be an HAProxy data type that the
/// table stores, and the value a 64-bit integer. Errors carry HAProxy's `Filter entry #n` text.
fn check_filters(filters: &[DataFilter], summary: &TableSummary, what: &str) -> Result<(), String> {
    for (i, f) in filters.iter().enumerate() {
        let err = |msg: &str| format!("{what} #{}: {msg}\n", i + 1);
        let Some((name, _)) = split_type(&f.data_type) else {
            return Err(err("Unknown data type"));
        };
        if !DATA_TYPES.contains(&name) {
            return Err(err("Unknown data type"));
        }
        if !summary.data_types.iter().any(|t| t == name) {
            return Err(err("Data type not stored in this table"));
        }
        if f.value.parse::<i128>().is_err() {
            return Err(err("Require a valid integer value to compare against"));
        }
    }
    Ok(())
}

/// `clear table <name>`: everything without arguments, else the entries that match the key and
/// the data filters (all of them when given).
fn clear_table(name: &str, filters: &[DataFilter], key: Option<&str>, backend: &mut dyn Backend) -> Response {
    let Some(table) = backend.table(name) else {
        return Response::err("No such table\n");
    };
    let summary = table.summary();
    if let Err(e) = check_filters(filters, &summary, "Filter entry") {
        return Response::err(e);
    }
    if filters.is_empty() && key.is_none() {
        table.clear();
        return Response::ok("");
    }
    let victims: Vec<String> = table
        .entries()
        .into_iter()
        .filter(|e| key.is_none_or(|k| k == e.key))
        .filter(|e| filters_match(&e.data, filters))
        .map(|e| e.key)
        .collect();
    for k in victims {
        table.remove(&k);
    }
    Response::ok("")
}

/// Checks `data.<type> <op> <value>` filters against one entry. An entry without the data type
/// never matches.
fn filters_match(data: &[TableValue], filters: &[DataFilter]) -> bool {
    filters.iter().all(|f| {
        let Some((name, index)) = split_type(&f.data_type) else {
            return false;
        };
        let Some(v) = data.iter().find(|v| v.name == name && v.index == index) else {
            return false;
        };
        let Ok(want) = f.value.parse::<i128>() else {
            return false;
        };
        match f.op.as_str() {
            "eq" => v.value == want,
            "ne" => v.value != want,
            "le" => v.value <= want,
            "ge" => v.value >= want,
            "lt" => v.value < want,
            "gt" => v.value > want,
            _ => false,
        }
    })
}

fn map_command(cmd: &MapCmd, backend: &mut dyn Backend) -> Response {
    match cmd {
        MapCmd::Show {
            kind,
            version,
            name,
        } => {
            if version.is_some() {
                return Response::err("Versioned map updates are not supported.\n");
            }
            match name {
                None => {
                    let mut out = String::new();
                    for (i, m) in backend.maps(*kind).into_iter().enumerate() {
                        out.push_str(&format!("{i} ({}) : {} entries\n", m.name, m.entries));
                    }
                    Response::ok(out)
                }
                Some(n) => match backend.map(*kind, n) {
                    None => Response::err(unknown_map(*kind)),
                    Some(m) => {
                        let mut out = String::new();
                        for (k, v) in m.entries() {
                            if *kind == MapKind::Acl {
                                out.push_str(&format!("{k}\n"));
                            } else {
                                out.push_str(&format!("{k} {v}\n"));
                            }
                        }
                        Response::ok(out)
                    }
                },
            }
        }
        MapCmd::Add {
            kind,
            version,
            name,
            key,
            value,
        } => {
            if version.is_some() {
                return Response::err("Versioned map updates are not supported.\n");
            }
            match backend.map(*kind, name) {
                None => Response::err(unknown_map(*kind)),
                Some(m) => match m.add(key, value) {
                    Ok(()) => Response::ok(""),
                    Err(e) => Response::err(with_newline(e)),
                },
            }
        }
        MapCmd::AddPayload {
            kind,
            version,
            name,
            payload,
        } => {
            if version.is_some() {
                return Response::err("Versioned map updates are not supported.\n");
            }
            let Some(m) = backend.map(*kind, name) else {
                return Response::err(unknown_map(*kind));
            };
            for line in payload.lines().filter(|l| !l.trim().is_empty()) {
                let (k, v) = match (*kind, line.split_once(char::is_whitespace)) {
                    (MapKind::Map, Some((k, v))) => (k.trim(), v.trim()),
                    (MapKind::Map, None) => (line.trim(), ""),
                    (MapKind::Acl, _) => (line.trim(), ""),
                };
                if let Err(e) = m.add(k, v) {
                    return Response::err(with_newline(e));
                }
            }
            Response::ok("")
        }
        MapCmd::Del { kind, name, key } => match backend.map(*kind, name) {
            None => Response::err(unknown_map(*kind)),
            Some(m) => {
                if m.del(key) {
                    Response::ok("")
                } else {
                    Response::err("Key not found.\n")
                }
            }
        },
        MapCmd::Set {
            kind,
            name,
            key,
            value,
        } => match backend.map(*kind, name) {
            None => Response::err(unknown_map(*kind)),
            Some(m) => match m.set(key, value) {
                Ok(true) => Response::ok(""),
                Ok(false) => Response::err("Key not found.\n"),
                Err(e) => Response::err(with_newline(e)),
            },
        },
        MapCmd::Clear {
            kind,
            version,
            name,
        } => {
            if version.is_some() {
                return Response::err("Versioned map updates are not supported.\n");
            }
            match backend.map(*kind, name) {
                None => Response::err(unknown_map(*kind)),
                Some(m) => {
                    m.clear();
                    Response::ok("")
                }
            }
        }
        MapCmd::Get { kind, name, value } => match backend.map(*kind, name) {
            None => Response::err(unknown_map(*kind)),
            Some(m) => match m.lookup(value) {
                None => Response::err("Key not found.\n"),
                Some(found) => {
                    if *kind == MapKind::Acl {
                        Response::ok(format!("{value}\n"))
                    } else {
                        Response::ok(format!("{value} {found}\n"))
                    }
                }
            },
        },
    }
}

fn unknown_map(kind: MapKind) -> &'static str {
    match kind {
        MapKind::Map => "Unknown map identifier. Please use #<id> or <file>.\n",
        MapKind::Acl => "Unknown ACL identifier. Please use #<id> or <file>.\n",
    }
}
