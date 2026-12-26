//! The executor: applies one parsed [`Command`] to a [`Backend`] on behalf of a [`Session`].
//!
//! The permission check runs first, using the table in `keywords` (see `Command::required_level`).
//! Replies follow HAProxy's texts: `Permission denied`, `No such backend.`, `No such server.`,
//! `Require 'backend/server'.`, and the `Unknown command` help.

mod anon;
mod env;
mod feedback;
mod help;
mod maps;
mod session;
mod ocsp;
mod acme;
mod ssl;
mod trust;

pub use env::hide_variable;
pub use session::Session;

use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::backend::{Backend, StickTable, TableEntry, TableValue, not_implemented};
use crate::command::{
    Command, CounterScope, DataFilter, FrontendCmd, ServerCmd, ServerRef, StatOpts, TableKey,
};
use crate::level::Level;
use crate::model::{DATA_TYPES, ProxyKind, StatRow, TableSummary};
use crate::render;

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
    /// Where an empty line follows every answer, none follows this one.
    pub glued: bool,
}

impl Response {
    pub(crate) fn ok(text: impl Into<String>) -> Self {
        Response {
            text: text.into(),
            ..Response::default()
        }
    }

    pub(crate) fn err(text: impl Into<String>) -> Self {
        Response {
            text: text.into(),
            error: true,
            ..Response::default()
        }
    }
}

const PERMISSION_DENIED: &str = "Permission denied\n";

/// Connections `show sess` lists at most, the oldest. A listing is bounded: one request must not be able to
/// make the endpoint write out everything.
pub const MAX_SESSIONS_SHOWN: usize = 1000;

/// Largest output produced by a single `show table`, `show map`, or `show acl` command.
/// Keeping each listing bounded ensures one command cannot exhaust memory before the caller caps the batch.
pub const MAX_SHOW_BYTES: usize = 16 * 1024 * 1024;

/// `get var <name>`: the type and the text of a process-wide variable, as HAProxy prints it.
/// Only `proc.` names are looked at; the text is shown with the printable characters only.
fn get_var(name: &str, backend: &mut dyn Backend) -> Response {
    const SHOWN: usize = 1024;
    if !name.starts_with("proc.") {
        return Response::err("Variable not found.\n");
    }
    let Some((kind, text)) = backend.process_var(name) else {
        return Response::err("Variable not found.\n");
    };
    let shown: String = text.chars().take(SHOWN).map(|c| if c.is_ascii_graphic() || c == ' ' { c } else { '.' }).collect();
    Response::ok(format!("{name}: type={kind} value=<{shown}>\n"))
}

/// `prompt help`, as HAProxy prints it.
pub(crate) const PROMPT_USAGE: &str = "Usage: prompt [help | n | i | p | timed]*
Changes the default prompt and interactive mode. Available options:
  help    display this help
  n       set to single-command mode (no prompt, single command)
  i       set to interactive mode only (no prompt, multi-command)
  p       set to prompt+interactive mode (prompt + multi-command)
  timed   toggle displaying the current date in the prompt
Without any argument, toggles between n/i->p, p->n.
";

/// `wait -h`, as HAProxy prints it.
pub const WAIT_USAGE: &str = "Usage: wait {-h|[-u] <duration>} [condition [args...]]
  - '-h' displays this help
  - '-u' activates uninterruptible mode
  - <duration> is the maximum wait time, optionally suffixed by the unit among
    'us', 'ms', 's', 'm', 'h', and 'd'. ; the default unit is milliseconds.
  - <condition> indicates what to wait for, no longer than the specified
    duration. Supported conditions are:
    - <none> : by default, just sleep for the specified duration.
    - srv-removable <px>/<sv> : wait for this server to become removable.
    - srv-unknown <px>/<sv> : wait for this server name to be available.
    - be-removable <px> : wait for this backend to become removable.
    - be-unknown <px> : wait for this backend name to become available.
";

/// Applies `cmd` to `backend` for `session`.
pub fn execute(cmd: &Command, session: &mut Session, backend: &mut dyn Backend) -> Response {
    let mut reply = run(cmd, session, backend);
    if let Some(key) = session.anon
        && !matches!(cmd, Command::ShowAnon | Command::SetAnon { .. } | Command::SetAnonGlobalKey(_))
    {
        reply.text = anon::hide(&reply.text, key, &backend.anon_names());
    }
    feedback::prefix(cmd, session, &mut reply);
    reply
}

/// Executes a command that is about the session alone, for whoever has no [`Backend`]. `None`: `cmd` is none of these.
pub fn execute_alone(cmd: &Command, session: &mut Session) -> Option<Response> {
    let mut reply = if session.level < cmd.required_level() { Response::err(PERMISSION_DENIED) } else { session.run(cmd)? };
    feedback::prefix(cmd, session, &mut reply);
    Some(reply)
}

fn run(cmd: &Command, session: &mut Session, backend: &mut dyn Backend) -> Response {
    match cmd {
        Command::Invalid { message } => return Response::err(message.clone()),
        Command::Unknown { words } => {
            return Response::err(help::unknown(&words.iter().map(String::as_str).collect::<Vec<_>>()));
        }
        _ => {}
    }
    if session.level < cmd.required_level() {
        return Response::err(PERMISSION_DENIED);
    }

    if let Some(reply) = session.run(cmd) {
        return reply;
    }
    match cmd {
        Command::Help(topic) => {
            let topic: Vec<&str> = topic.iter().flat_map(|t| t.split(' ')).collect();
            Response::ok(help::help(session.level, &topic))
        }
        // Whoever keeps the connection looks at the token before it has anything executed.
        Command::Auth(_) => Response::err("No token is needed here.\n"),
        Command::Glued(of) => Response { glued: true, ..run(of, session, backend) },
        Command::ShowAnon => Response::ok(match session.anon {
            None => "Anonymized mode disabled\n".to_string(),
            // The key is for operators, as in HAProxy: users see that the mode is on.
            Some(key) if session.level >= Level::Operator => format!("Anonymized mode enabled\nKey : {key}\n"),
            Some(_) => "Anonymized mode enabled\n".to_string(),
        }),
        Command::SetAnon { on: false, .. } => {
            session.anon = None;
            Response::ok("")
        }
        Command::SetAnon { on: true, key } => {
            let key = match key {
                Some(k) => *k,
                None => match backend.anon_global_key() {
                    0 => anon::random_key(),
                    k => k,
                },
            };
            session.anon = Some(key);
            Response::ok("")
        }
        Command::SetAnonGlobalKey(key) => match backend.set_anon_global_key(*key) {
            Ok(()) => Response::ok(""),
            Err(e) => Response::err(with_newline(e)),
        },
        Command::GetVar { name } => get_var(name, backend),
        Command::SetVar { name, text } => {
            if !session.experimental {
                return Response::err("This command is restricted to experimental mode only.\n");
            }
            match backend.set_process_var(name, text) {
                Ok(()) => Response::ok(""),
                Err(e) => Response::err(with_newline(e)),
            }
        }
        Command::ShowCliSockets => Response::ok(render::render_cli_sockets(&backend.cli_sockets())),
        Command::ShowFilter(query) => match crate::filters::answer(query, |proxy| backend.filters(proxy)) {
            Ok(text) => Response::ok(text),
            Err(why) => Response::err(with_newline(why)),
        },
        Command::ShowLibs => Response::ok(render::render_libs(&backend.libs())),
        Command::ShowVersion => {
            let version = backend.info().get("Version").unwrap_or_default().to_string();
            Response::ok(format!("{version}\n"))
        }
        Command::ShowInfo(opts) => Response::ok(render::render_info(&backend.info(), opts)),
        Command::ShowStat(opts) => show_stat(opts, session.socket_level(), backend),
        Command::DumpStatsFile => match backend.dump_stats_file() {
            Some(text) => Response::ok(text),
            None => Response::err(not_implemented("dump stats-file")),
        },
        Command::ShowStartupLogs => Response::ok(backend.startup_logs()),
        Command::WaitHelp => Response::ok(WAIT_USAGE),
        Command::Wait { .. } => match backend.waited() {
            Ok(text) => Response::ok(with_newline(text)),
            Err(why) => Response::err(with_newline(why)),
        },
        Command::ShowSchemaJson => Response::ok(crate::schema::SCHEMA),
        Command::ShowErrors { proxy, side } => {
            let shown: Vec<_> = backend
                .errors()
                .into_iter()
                .filter(|r| proxy.as_ref().is_none_or(|p| *p == r.proxy) && side.is_none_or(|s| s == r.side))
                .collect();
            Response::ok(crate::errors::render_errors(&shown))
        }
        Command::ShowEvents(opts) => crate::events::run(opts, session.level(), backend),
        Command::ShowServersState { backend: be } => {
            let Ok(be) = be.as_ref().map(|name| backend.backend_name(name).ok_or(())).transpose() else {
                return Response::err("No such backend.\n");
            };
            let rows: Vec<_> = backend
                .servers()
                .into_iter()
                .filter(|s| be.as_ref().is_none_or(|name| &s.be_name == name))
                .collect();
            Response::ok(render::render_servers_state(&rows))
        }
        Command::ShowBackend => Response::ok(render::render_backends(&backend.backend_names())),
        Command::ShowServersConn { backend: be } => {
            let Ok(be) = be.as_ref().map(|name| backend.backend_name(name).ok_or(())).transpose() else {
                return Response::err("No such backend.\n");
            };
            let mut all = backend.server_conns();
            all.rows.retain(|c| be.as_ref().is_none_or(|name| &c.be_name == name));
            Response::ok(render::render_servers_conn(&all))
        }
        Command::ShowActivity { thread } => match backend.activity() {
            None => Response::err(not_implemented("show activity")),
            Some(a) => match thread.unwrap_or(-1) {
                n if n < -1 || n > a.threads.len() as i64 => Response::err("Thread ID number must be between -1 and nbthread\n"),
                n => Response::ok(render::render_activity(&a, n)),
            },
        },
        Command::ShowCache => Response::ok(backend.show_cache()),
        Command::ClearCache { site } => match backend.clear_cache(site.as_deref()) {
            Ok(text) => Response::ok(text),
            Err(why) => Response::err(with_newline(why)),
        },
        Command::ShowThreads => match backend.activity() {
            None => Response::err(not_implemented("show threads")),
            Some(a) => Response::ok(render::render_threads(&a)),
        },
        Command::Trace(words) => {
            let Some(mut source) = backend.trace() else { return Response::err(not_implemented("trace")) };
            let words: Vec<&str> = words.iter().map(String::as_str).collect();
            let said = crate::trace::statement(&words, &mut source);
            backend.set_trace(source.settings);
            said.map_or_else(Response::err, Response::ok)
        }
        Command::ShowTrace(name) => match backend.trace() {
            Some(source) => crate::trace::show(name.as_deref(), &source).map_or_else(Response::err, Response::ok),
            None => Response::err(not_implemented("show trace")),
        },
        Command::ShowResolvers { id } => {
            let mut all = backend.resolvers();
            if let Some(id) = id {
                all.retain(|r| r.id == *id);
                if all.is_empty() {
                    return Response::err("Can't find that resolvers section\n");
                }
            }
            Response::ok(render::render_resolvers(&all))
        }
        Command::ShowSess(query) => match backend.sessions(query, MAX_SESSIONS_SHOWN) {
            Ok(found) => Response::ok(crate::sess::render(query, &found)),
            Err(why) => Response::err(format!("{why}\n")),
        },
        Command::ShowSessHelp => Response::ok(crate::sess::usage()),
        Command::ShowQuic(query) => match backend.quic_conns(query, MAX_SESSIONS_SHOWN) {
            Ok(found) => Response::ok(crate::quic::render(query, &found)),
            Err(why) => Response::err(format!("{why}\n")),
        },
        Command::ShowQuicHelp => Response::ok(crate::quic::usage()),
        Command::ShowEnv { name } => env::show(name.as_deref(), &backend.env()),

        Command::ShowTable(query) => show_table(query, session.level(), backend),
        Command::ShowPeers { dict, section } => {
            if *dict {
                return Response::err("show peers dict: the dictionary caches are not kept by UniProxy\n");
            }
            match crate::peers::show(&backend.peers(), section.as_deref()) {
                Some(text) => Response::ok(text),
                None => Response::err("No such peers section\n"),
            }
        }
        Command::ShowVrrp { section } => {
            let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
            match crate::vrrp::show(&backend.vrrp(), section.as_deref(), now) {
                Some(text) => Response::ok(text),
                None => Response::err("No such vrrp section\n"),
            }
        }
        Command::ClearTable { name, filters, key } => {
            clear_table(name, filters, key.as_ref(), backend)
        }
        Command::SetTable { name, key, data } => match backend.table(name) {
            None => Response::err("No such table\n"),
            Some(t) => {
                let set = match key {
                    TableKey::Key(key) => t.set(key, data),
                    TableKey::Ptr(_) => match entry_of(t, key) {
                        Ok(Some(e)) => t.set_printed(&e.key, data),
                        Ok(None) => Ok(()),
                        Err(why) => Err(why.into()),
                    },
                };
                set.map_or_else(|e| Response::err(with_newline(e)), |()| Response::ok(""))
            }
        },

        Command::ClearCounters(scope) => {
            if let CounterScope::Server { server, .. } = scope
                && let Err(e) = lookup_server(backend, server)
            {
                return Response::err(e);
            }
            match backend.clear_counters(scope) {
                Ok(()) if matches!(scope, CounterScope::Server { .. }) => {
                    Response::ok("Server counters cleared.\n")
                }
                Ok(()) => Response::ok(""),
                Err(e) => Response::err(with_newline(e)),
            }
        }

        Command::Map(m) => maps::run(m, backend),

        Command::Server(s) => server_command(s, backend),
        Command::Roster(r) => crate::roster::run(r, backend),
        Command::Frontend(f) => frontend_command(f, backend),
        Command::Backend(b) => match backend.control_backend(b) {
            Ok(()) => Response::ok(""),
            Err(e) => Response::err(with_newline(e)),
        },
        Command::MaxconnGlobal(v) => match backend.set_global_maxconn(*v) {
            Ok(()) => Response::ok(""),
            Err(e) => Response::err(with_newline(e)),
        },
        Command::RateLimit { setting, value } => match backend.set_rate_limit(*setting, *value) {
            Ok(()) => Response::ok(""),
            Err(e) => Response::err(with_newline(e)),
        },
        Command::ShutdownSession { id } => match backend.shutdown_session(*id) {
            Ok(()) => Response::ok(""),
            Err(e) => Response::err(with_newline(e)),
        },

        Command::ShowSslCert { file } => ssl::show(file.as_deref(), backend),
        Command::ShowSslJwt => ssl::show_jwt(backend),
        Command::SetSslJwt { file, on } => ssl::change(backend, if *on { "add ssl jwt" } else { "del ssl jwt" }, |c| c.set_jwt(file, *on)),
        Command::NewSslCert { file } => ssl::change(backend, "new ssl cert", |c| c.new_file(file)),
        Command::SetSslCert { file, payload } => {
            ssl::change(backend, "set ssl cert", |c| c.set(file, &payload.0))
        }
        Command::CommitSslCert { file } => ssl::change(backend, "commit ssl cert", |c| c.commit(file)),
        Command::AbortSslCert { file } => ssl::change(backend, "abort ssl cert", |c| c.abort(file)),
        Command::DelSslCert { file } => ssl::change(backend, "del ssl cert", |c| c.del(file)),
        Command::ShowSslCrtList { file, names_only } => ssl::show_crt_list(backend, file.as_deref(), *names_only),
        Command::AddSslCrtList { file, line } => {
            ssl::crt_list_change(backend, "add ssl crt-list", |c| c.add(file, line))
        }
        Command::DelSslCrtList { file, spec } => {
            ssl::crt_list_change(backend, "del ssl crt-list", |c| c.del(file, spec))
        }
        Command::ShowSslSni { frontend, expired } => ssl::show_sni(backend, frontend.as_deref(), *expired),
        Command::ShowSslOcspResponse { format, target } => ocsp::show(backend, *format, target.as_deref()),
        Command::ShowSslOcspUpdates => ocsp::updates(backend),
        Command::AcmeStatus => acme::status(backend),
        Command::AcmeRenew { cert } => acme::renew(backend, cert),
        Command::AcmeChallengeReady { cert, domain } => acme::challenge_ready(backend, cert, domain),
        Command::SetSslOcspResponse { response } => ocsp::set(backend, response),
        Command::UpdateSslOcspResponse { file } => ocsp::update(backend, file),
        Command::TrustFile { kind, op } => trust::run(backend, *kind, op),

        Command::Unsupported { name } => Response::err(not_here(name)),

        Command::Invalid { .. } | Command::Unknown { .. } => unreachable!("handled above"),
        Command::Quit | Command::Echo(_) | Command::Prompt(_) | Command::PromptHelp | Command::ExpertMode(_) | Command::ExperimentalMode(_) => Response::default(),
        Command::SetLevel(_) | Command::ShowCliLevel | Command::SetTimeoutCli(_) | Command::SetSeverity(_) => Response::default(),
    }
}

/// The answer to a command of HAProxy that is not here, with what to do instead, or why it is not.
fn not_here(name: &str) -> String {
    let why = match name {
        "add backend" | "del backend" | "purge backend" => "A backend belongs to a route of the configuration: change it there and reload, which loses no connection.",
        "set server fqdn" | "set server name" | "set server ssl" => "Change it in the configuration and reload, or put another server in its place with 'add server'.",
        "httpclient" => "The proxy asks nobody in the name of whoever gives commands: it may reach what they may not.",
        "dump ssl cert" => "Private keys do not leave the process.",
        "kill" => "Every command has a limit of time here.",
        "show pools" => "There are no pools of memory here.",
        _ => return not_implemented(name),
    };
    format!("'{name}' is not implemented. {why}\n")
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
    let target = backend.resolve(target);
    if !backend.has_backend(&target.backend) {
        return Err("No such backend.\n".to_string());
    }
    backend
        .server(&target.backend, &target.server)
        .ok_or_else(|| "No such server.\n".to_string())
}

/// `expert-mode [on|off]`: without an argument it tells whether the mode is on.
fn server_command(cmd: &ServerCmd, backend: &mut dyn Backend) -> Response {
    let target = match cmd {
        ServerCmd::State { target, .. }
        | ServerCmd::Weight { target, .. }
        | ServerCmd::Addr { target, .. }
        | ServerCmd::Health { target, .. }
        | ServerCmd::Agent { target, .. }
        | ServerCmd::CheckPlace { target, .. }
        | ServerCmd::AgentPlace { target, .. }
        | ServerCmd::AgentSend { target, .. }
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
        ServerCmd::Addr { addr, port, .. } => srv.set_addr(addr, *port).map(|report| format!("{report}\n")),
        ServerCmd::Health { state, .. } => srv.set_health(*state).map(|()| String::new()),
        ServerCmd::Agent { up, .. } => srv.set_agent(*up).map(|()| String::new()),
        ServerCmd::CheckPlace { addr, port, .. } => srv.set_check_place(*addr, *port).map(|()| String::new()),
        ServerCmd::AgentPlace { addr, port, .. } => srv.set_agent_place(*addr, *port).map(|()| String::new()),
        ServerCmd::AgentSend { text, .. } => srv.set_agent_send(text).map(|()| String::new()),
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
fn show_stat(opts: &StatOpts, socket_level: Level, backend: &mut dyn Backend) -> Response {
    match opts.domain.as_deref() {
        None | Some("proxy") => {}
        Some("resolvers") => return Response::err(not_implemented("show stat domain resolvers")),
        Some(_) => return Response::err("Invalid statistics domain.\n"),
    }
    let mut rows = backend.stats();
    if opts.up || opts.no_maint {
        say_how_many_are_up(&mut rows);
    }
    if let Some(t) = &opts.target {
        // (A frontend and a backend may have the same name.)
        let named = |row: &StatRow| row.cell("pxname") == t.proxy;
        let number = if rows.iter().any(named) { None } else { t.proxy.parse::<i64>().ok().filter(|iid| *iid != 0) };
        if number.is_none() && !rows.iter().any(named) {
            return Response::err("No such proxy.\n");
        }
        let is_meant = |row: &StatRow| {
            // (Only servers and listeners have a number of their own.)
            let is_one = matches!(row.kind, ProxyKind::Server | ProxyKind::Listener);
            number.map_or_else(|| named(row), |iid| iid == -1 || iid == row.iid()) && t.kind_mask & row.kind.selector_bit() != 0 && (!is_one || t.sid == -1 || t.sid == row.sid())
        };
        rows.retain(is_meant);
    }
    rows.retain(|row| !is_left_out(row, opts));
    if socket_level < Level::Operator {
        rows.iter_mut().for_each(|row| OF_OPERATORS.iter().for_each(|name| row.unset(name)));
    }
    Response::ok(render::render_stat(&rows, opts.format, opts.desc))
}

/// The columns that only a socket of level operator shows: where the servers are, and what names them to a client.
pub const OF_OPERATORS: [&str; 3] = ["addr", "cookie", "algo"];

/// A server that `up` or `no-maint` leaves out. One that is down and coming up is shown.
pub fn is_left_out(row: &StatRow, opts: &StatOpts) -> bool {
    let status = row.cell("status");
    row.kind == ProxyKind::Server
        && ((opts.up || opts.no_maint) && status.starts_with("MAINT") || opts.up && matches!(status, "DOWN" | "DOWN (agent)"))
}

/// Where servers are left out, the row of the backend says how many of them are up.
fn say_how_many_are_up(rows: &mut [StatRow]) {
    let mut counts: HashMap<i64, (u32, u32)> = HashMap::new();
    for server in rows.iter().filter(|row| row.kind == ProxyKind::Server) {
        let (up, all) = counts.entry(server.iid()).or_default();
        let status = server.cell("status");
        *up += u32::from(!status.starts_with("DOWN") && !status.starts_with("MAINT"));
        *all += 1;
    }
    for row in rows.iter_mut().filter(|row| row.kind == ProxyKind::Backend) {
        let (up, all) = counts.get(&row.iid()).copied().unwrap_or_default();
        let status = format!("{} ({up}/{all})", row.cell("status"));
        row.set("status", status);
    }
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
    if let Some(k) = &query.key {
        let entry = match entry_of(table, k) {
            Ok(entry) => entry,
            Err(why) => return Response::err(why),
        };
        if let Some(entry) = entry
            && filters_match(&entry.data, &query.filters)
        {
            out.push_str(&entry_line(&entry));
        }
        return Response::ok(out);
    }
    let mut truncated = false;
    table.for_each_entry(&mut |entry| {
        if filters_match(&entry.data, &query.filters) {
            let line = entry_line(&entry);
            if out.len() + line.len() > MAX_SHOW_BYTES {
                truncated = true;
                return false;
            }
            out.push_str(&line);
        }
        true
    });
    if truncated {
        out.push_str(&format!("# output truncated at {MAX_SHOW_BYTES} bytes\n"));
    }
    Response::ok(out)
}

fn table_head(t: &TableSummary) -> String {
    format!("# table: {}, type: {}, size:{}, used:{}\n", t.name, t.key_type, t.size, t.used)
}

/// `<ptr>: key=<key> use=<n> exp=<ms> shard=<n> <type>=<value>...`, as HAProxy's dump prints it. (A table is in one
/// piece here: the shard of `peers` is always 0.)
fn entry_line(e: &TableEntry) -> String {
    let mut line = format!("{}: key={} use={} exp={} shard=0", e.ptr, e.key, e.use_count, e.expire_ms);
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
/// The entry that a command names. A key may have none, and a pointer has been read from a list.
fn entry_of(table: &dyn StickTable, key: &TableKey) -> Result<Option<TableEntry>, &'static str> {
    match key {
        TableKey::Key(key) => Ok(table.entry(key)),
        TableKey::Ptr(ptr) => table.entry_at(*ptr).map(Some).ok_or("No entry can be found matching ptr.\n"),
    }
}

fn clear_table(name: &str, filters: &[DataFilter], key: Option<&TableKey>, backend: &mut dyn Backend) -> Response {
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
    let Some(key) = key else {
        table.remove_those(&mut |e| filters_match(&e.data, filters));
        return Response::ok("");
    };
    match entry_of(table, key) {
        Err(why) => return Response::err(why),
        Ok(Some(e)) if filters_match(&e.data, filters) => _ = table.remove(&e.key),
        Ok(_) => {}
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
