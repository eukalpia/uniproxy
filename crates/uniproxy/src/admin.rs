//! Where the operator comes in: the admin endpoint (`listen.admin`), and the sockets that take the commands of
//! HAProxy's stats socket (`listen.command_sockets`). One thread serves them all.

use std::sync::Arc;
use std::time::Duration;

use uniproxy_addr::Addr;
use uniproxy_admin::{Admin, CliSocket, CommandSocket, Endpoint, Level, Severity, SocketRules};
use uniproxy_config::Config;
use uniproxy_config::model::{self, AccessLevel, Address, ListenOptions, SeverityOutput, TcpKeepAlive};
use uniproxy_rt::{Runtime, SharedListener, ThreadCtx, note};
use uniproxy_tls::ServedCerts;

use crate::certs::{self, Files};
use crate::master_cli::line;
use crate::tcp_listeners::listen;

/// How long a client of the admin endpoint may take for its TLS handshake: as the head timeout
/// of the sites.
const HANDSHAKE: Duration = Duration::from_secs(10);

/// Whether the configuration lets anybody give commands.
pub(crate) fn is_wanted(config: &Config) -> bool {
    config.listen.admin.is_some() || !config.listen.command_sockets.is_empty() || line::is_here()
}

/// Every address that the thread of the admin endpoint listens on, with the options that count.
pub(crate) fn addresses(config: &Config) -> impl Iterator<Item = (&Address, ListenOptions)> {
    let l = &config.listen;
    let http = l.admin.iter().map(|a| (a, unix_opts(a, &l.admin_opts).0));
    http.chain(l.command_sockets.iter().map(|s| (&s.address, command_opts(s))))
}

/// The admin endpoint and the command sockets until their thread takes them.
pub(crate) struct AdminSlot {
    pub doors: Doors,
    pub admin: Admin,
}

/// Their open listeners.
pub(crate) struct Doors {
    http: Option<(SharedListener, Option<uniproxy_tls::ListenerTls>)>,
    commands: Vec<(SharedListener, model::CommandSocket)>,
    silence: Duration,
}

impl Doors {
    pub(crate) fn open(config: &Config, certs: &Arc<ServedCerts>, files: Files<'_>) -> Result<Doors, String> {
        let http = config.listen.admin.as_ref().map(|address| http(address, config, certs, files)).transpose()?;
        let commands = config.listen.command_sockets.iter().map(|s| Ok((commands(s)?, s.clone()))).collect::<Result<_, String>>()?;
        Ok(Doors { http, commands, silence: config.api.session_timeout })
    }

    /// Other machines can reach the HTTP endpoint.
    pub(crate) fn is_public(&self) -> bool {
        self.http.as_ref().is_some_and(|(l, _)| !l.local_addr().is_local())
    }

    /// For `show cli sockets`.
    pub(crate) fn names(&self, config: &Config) -> Vec<CliSocket> {
        // Over HTTP requests are taken at user level, and at admin level with the token.
        let of_http = if config.api.token.is_some() { Level::Admin } else { Level::User };
        let http = self.http.iter().map(|(l, _)| CliSocket { address: l.local_addr().to_string(), level: of_http });
        http.chain(self.commands.iter().map(|(l, s)| CliSocket { address: as_haproxy(l.local_addr()), level: level(s.level) })).collect()
    }
}

impl AdminSlot {
    /// Runs as long as the process.
    pub(crate) async fn serve(self) {
        let AdminSlot { doors, admin } = self;
        let alone = ThreadCtx { index: 0, threads: 1 };
        let endpoint = Endpoint::new(admin);
        let sockets = doors.commands.into_iter().map(|(l, s)| CommandSocket {
            accept: l.local(&alone),
            rules: SocketRules {
                level: level(s.level),
                severity: match s.severity_output {
                    SeverityOutput::None => Severity::None,
                    SeverityOutput::Number => Severity::Number,
                    SeverityOutput::String => Severity::String,
                },
                token: s.token.map(|t| t.0),
            },
        });
        endpoint.take_commands(sockets.collect(), line::take(), doors.silence);
        let Some((l, tls)) = doors.http else { return };
        let accept = l.local(&alone);
        match tls {
            None => endpoint.serve(accept, |tcp| async move { Some(tcp) }).await,
            Some(cfg) => {
                let handshake = move |tcp| {
                    let cfg = cfg.clone();
                    async move { uniproxy_tls::TlsStream::accept(tcp, cfg.get(), HANDSHAKE).await.ok() }
                };
                endpoint.serve(accept, handshake).await
            }
        }
    }
}

fn level(level: AccessLevel) -> Level {
    match level {
        AccessLevel::User => Level::User,
        AccessLevel::Operator => Level::Operator,
        AccessLevel::Admin => Level::Admin,
    }
}

/// An address as HAProxy writes it in `show cli sockets`.
pub(crate) fn as_haproxy(addr: Addr) -> String {
    match addr {
        Addr::Ip(a) if a.is_ipv4() => format!("ipv4@{a}"),
        Addr::Ip(a) => format!("ipv6@{a}"),
        Addr::Unix(a) => {
            let text = a.to_string();
            text.split_once(':').map_or(text.clone(), |(kind, name)| format!("{kind}@{name}"))
        }
    }
}

/// Opens a listener, or takes over the one the master opened. One thread serves it: a single socket.
fn open(what: &str, address: &Address, opts: &ListenOptions) -> Result<SharedListener, String> {
    let (effective, world_mode) = unix_opts(address, opts);
    if let Some(mode) = world_mode {
        note!(
            "warning: {what} {address} has mode {mode:04o}, allowing other local users to reach \
             the admin socket; prefer 0600 or 0660"
        );
    }
    listen(&Runtime::new(1), address, &effective)
}

fn http(address: &Address, config: &Config, certs: &Arc<ServedCerts>, files: Files<'_>) -> Result<(SharedListener, Option<uniproxy_tls::ListenerTls>), String> {
    let shared = http_listener(address, &config.listen.admin_opts)?;
    let tls = config.listen.admin_tls.as_ref().map(|t| certs::admin(t, certs, &config.tls.policy, files)).transpose()?;
    if tls.is_none() && config.api.token.is_some() && !shared.local_addr().is_local() {
        note!(
            "warning: api.token is set and listen.admin {} is not on loopback without tls: the token \
             and the commands go in the clear. Add listen.admin: {{address, tls: {{cert, key}}}}.",
            shared.local_addr()
        );
    }
    Ok((shared, tls))
}

/// The options of a command socket. A client that has vanished is found out: one that follows a ring may be
/// silent for as long as it likes.
fn command_opts(s: &model::CommandSocket) -> ListenOptions {
    let mut opts = unix_opts(&s.address, &s.opts).0;
    if !matches!(s.address, Address::Unix(_)) && opts.keepalive.is_none() {
        opts.keepalive = Some(TcpKeepAlive { idle: Some(Duration::from_secs(60)), interval: Some(Duration::from_secs(10)), count: Some(6) });
    }
    opts
}

fn commands(s: &model::CommandSocket) -> Result<SharedListener, String> {
    let shared = open("listen.command_sockets:", &s.address, &command_opts(s))?;
    let addr = shared.local_addr();
    if !addr.is_local() {
        let who = if s.token.is_some() { "the token and the commands go in the clear" } else { "anyone who can reach it gives commands" };
        note!("warning: the command socket {addr} is open to other machines: {who}");
    } else if addr.unix().is_none() && s.token.is_none() && s.level != AccessLevel::User {
        note!("warning: every user of this machine may give commands on {addr}: prefer a unix socket, or set its token");
    }
    note!("commands {addr} (level {})", level(s.level).as_str());
    Ok(shared)
}

/// Effective listener options for `listen.admin` and the command sockets: filesystem Unix sockets default to owner-only
/// `0600` when no `mode` is specified, and an explicit world-accessible mode (`mode & 0o007 != 0`)
/// is returned so the caller logs a warning.
pub(crate) fn unix_opts(address: &Address, opts: &ListenOptions) -> (ListenOptions, Option<u32>) {
    let Address::Unix(u) = address else {
        return (opts.clone(), None);
    };
    if u.path().is_none() {
        return (opts.clone(), None);
    }
    match opts.mode {
        None => {
            let mut restricted = opts.clone();
            restricted.mode = Some(0o600);
            (restricted, None)
        }
        Some(mode) => (opts.clone(), (mode & 0o007 != 0).then_some(mode)),
    }
}

fn http_listener(address: &Address, opts: &ListenOptions) -> Result<SharedListener, String> {
    let shared = open("listen.admin", address, opts)?;
    let addr = shared.local_addr();
    if !addr.is_local() {
        note!(
            "warning: the admin endpoint {addr} has no authentication and is not on a loopback \
             address; anyone who can reach it sees all statistics. Prefer 127.0.0.1 or an internal network."
        );
    }
    match addr {
        Addr::Ip(addr) => note!("admin http://{addr}/metrics"),
        Addr::Unix(addr) => note!("admin {addr} (HTTP: /metrics)"),
    }
    Ok(shared)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn admin_unix_socket_defaults_to_0600_and_warns_on_world_access() {
        let dir = std::env::temp_dir().join(format!("uniproxy-admin-mode-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("admin.sock");
        let unix = uniproxy_addr::UnixAddr::parse(&format!("unix:{}", sock.display()))
            .unwrap()
            .unwrap();
        let addr = Address::Unix(unix);

        // Default mode on a Unix admin socket must be 0600 with no warning.
        let (eff, warn) = unix_opts(&addr, &ListenOptions::default());
        assert_eq!(eff.mode, Some(0o600));
        assert_eq!(warn, None);

        // Explicit group-only mode is preserved without a world-access warning.
        let group = ListenOptions { mode: Some(0o660), ..ListenOptions::default() };
        let (eff, warn) = unix_opts(&addr, &group);
        assert_eq!(eff.mode, Some(0o660));
        assert_eq!(warn, None);

        // Explicit world-accessible mode triggers the warning.
        let world = ListenOptions { mode: Some(0o666), ..ListenOptions::default() };
        let (eff, warn) = unix_opts(&addr, &world);
        assert_eq!(eff.mode, Some(0o666));
        assert_eq!(warn, Some(0o666));

        // TCP address is untouched.
        let tcp = Address::Ip("127.0.0.1:0".parse().unwrap());
        let (eff, warn) = unix_opts(&tcp, &ListenOptions::default());
        assert_eq!(eff.mode, None);
        assert_eq!(warn, None);

        // Binding a real Unix admin socket with default options sets 0600 on disk.
        let listener = http_listener(&addr, &ListenOptions::default()).unwrap();
        let mode = std::fs::symlink_metadata(&sock).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        drop(listener);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

