//! One `server` line on its own: what `add server` of the runtime API says of a server.

use std::path::Path;

use uniproxy_config::model::{Action, Backend, BackendTls, HealthCheck, ServerSocket};

use crate::{Severity, convert};

/// The keywords that such a line may have, and how many values follow each. They are those that
/// HAProxy takes there and that say something of one server here.
pub const SERVER_KEYWORDS: &[(&str, usize)] = &[
    ("addr", 1),
    ("agent-addr", 1),
    ("agent-check", 0),
    ("agent-inter", 1),
    ("agent-port", 1),
    ("agent-send", 1),
    ("alpn", 1),
    ("backup", 0),
    ("ca-file", 1),
    ("check", 0),
    ("check-alpn", 1),
    ("check-pool-conn-name", 1),
    ("check-proto", 1),
    ("check-reuse-pool", 0),
    ("check-send-proxy", 0),
    ("check-sni", 1),
    ("check-ssl", 0),
    ("ciphers", 1),
    ("ciphersuites", 1),
    ("cookie", 1),
    ("crl-file", 1),
    ("crt", 1),
    ("curves", 1),
    ("disabled", 0),
    ("downinter", 1),
    ("error-limit", 1),
    ("fall", 1),
    ("fastinter", 1),
    ("force-tlsv12", 0),
    ("force-tlsv13", 0),
    ("guid", 1),
    ("id", 1),
    ("idle-ping", 1),
    ("init-state", 1),
    ("inter", 1),
    ("max-reuse", 1),
    ("maxconn", 1),
    ("maxqueue", 1),
    ("minconn", 1),
    ("no-backup", 0),
    ("no-check", 0),
    ("no-check-reuse-pool", 0),
    ("no-ssl-reuse", 0),
    ("no-tfo", 0),
    ("no-tls-tickets", 0),
    ("no-tlsv12", 0),
    ("no-tlsv13", 0),
    ("non-stick", 0),
    ("observe", 1),
    ("no-check-sni-auto", 0),
    ("no-sni-auto", 0),
    ("on-error", 1),
    ("on-marked-down", 1),
    ("on-marked-up", 1),
    ("pool-conn-name", 1),
    ("port", 1),
    ("proto", 1),
    ("proxy-v2-options", 1),
    ("rise", 1),
    ("send-proxy", 0),
    ("send-proxy-v2", 0),
    ("send-proxy-v2-ssl", 0),
    ("send-proxy-v2-ssl-cn", 0),
    ("slowstart", 1),
    ("sni", 1),
    // With `usesrc` and `interface`, each with a value, after it.
    ("source", 1),
    ("ssl", 0),
    ("ssl-max-ver", 1),
    ("ssl-min-ver", 1),
    ("ssl-reuse", 0),
    ("stick", 0),
    ("strict-maxconn", 0),
    ("tfo", 0),
    ("tls-tickets", 0),
    ("track", 1),
    ("verify", 1),
    ("verifyhost", 1),
    ("weight", 1),
];

/// The backend that the server joins, as far as its line leans on it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Around {
    /// `mode http`, not `mode tcp`.
    pub http: bool,
    /// Its clients keep their server by a cookie.
    pub cookies: bool,
    /// `option httpchk`.
    pub http_checks: bool,
    /// `use-fcgi-app`.
    pub fastcgi: bool,
    pub fullconn: Option<u32>,
}

/// What a line says, in terms of the configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerLine {
    pub backend: Backend,
    pub tls: BackendTls,
    pub socket: ServerSocket,
    pub health: HealthCheck,
    /// `track [<backend>/]<server>`.
    pub track: Option<(Option<String>, String)>,
    /// What does not work as the line has it.
    pub warnings: Vec<String>,
}

/// Reads `server <name> <words>...`: the address and the keywords after it.
pub fn server_line(around: Around, name: &str, words: &[String], base_dir: Option<&Path>) -> Result<ServerLine, String> {
    let allowed = |c: &char| c.is_ascii_alphanumeric() || matches!(c, '.' | ':' | '_' | '-');
    if let Some(c) = name.chars().find(|c| !allowed(c)) {
        return Err(format!("character {c:?} is not permitted in server name {name:?}."));
    }
    let [address, options @ ..] = words else {
        return Err("'server' expects <name> and <addr>[:<port>] as arguments.".into());
    };
    // A new server begins with nothing, as in HAProxy. What the configuration had in its
    // `default-server` lines is not known any more.
    let options = match options {
        [from, origin, rest @ ..] if from == "from" && origin == "none" => rest,
        [from, ..] if from == "from" => return Err("'from' takes only 'none' here: the 'default-server' lines are not kept.".into()),
        all => all,
    };
    let mut line = format!("server {} {}", quoted(name)?, quoted(address)?);
    let (mut track, mut checked, mut rest) = (None, false, options);
    while let [word, after @ ..] = rest {
        let Some(&(_, values)) = SERVER_KEYWORDS.iter().find(|(keyword, _)| keyword == word) else {
            return Err(format!("unknown keyword {word:?}: 'add server help' lists those that a new server may have."));
        };
        let Some((values, after)) = after.split_at_checked(values) else {
            return Err(format!("'{word}' expects a value."));
        };
        rest = after;
        let mut values = values.to_vec();
        while let ("source", [more, value, after @ ..]) = (word.as_str(), rest)
            && matches!(more.as_str(), "usesrc" | "interface")
        {
            values.extend([more.clone(), value.clone()]);
            rest = after;
        }
        checked |= matches!(word.as_str(), "check" | "agent-check");
        match (word.as_str(), &*values) {
            ("track", [of]) => {
                track = Some(match of.split_once('/') {
                    Some((backend, server)) => (Some(backend.to_owned()), server.to_owned()),
                    None => (None, of.clone()),
                });
            }
            // All servers of such a backend speak it.
            ("proto", [proto]) if proto == "fcgi" && around.fastcgi => {}
            _ => {
                for w in std::iter::once(word).chain(&values) {
                    line.push(' ');
                    line.push_str(&quoted(w)?);
                }
            }
        }
    }
    if track.is_some() && checked {
        return Err("a server that tracks another one has no checks of its own: 'track' excludes 'check' and 'agent-check'.".into());
    }
    let line = read(&line, around, base_dir)?;
    Ok(ServerLine { backend: Backend { name: Some(name.to_owned()), ..line.backend }, track, ..line })
}

/// Reads the line in a configuration that has nothing else.
fn read(line: &str, around: Around, base_dir: Option<&Path>) -> Result<ServerLine, String> {
    let mut before = vec![
        "defaults".to_owned(),
        "timeout connect 5s".into(),
        "timeout client 30s".into(),
        "timeout server 30s".into(),
        "listen new".into(),
        "bind 127.0.0.1:1".into(),
        format!("mode {}", if around.http { "http" } else { "tcp" }),
    ];
    before.extend((around.http && around.cookies).then(|| "cookie SERVERID insert".to_owned()));
    before.extend((around.http && around.http_checks).then(|| "option httpchk".to_owned()));
    before.extend(around.fullconn.map(|n| format!("fullconn {n}")));
    let at = before.len() + 1;
    let done = convert(&format!("{}\n{line}\n", before.join("\n")), "add server", base_dir);
    let told = |severity: Severity| -> Vec<String> {
        // The other lines are not the caller's.
        done.diagnostics.iter().filter(|d| d.severity == severity && (d.line == at || severity == Severity::Error)).map(|d| d.message.clone()).collect()
    };
    let Some(yaml) = &done.yaml else { return Err(told(Severity::Error).join("; ")) };
    let config = uniproxy_config::from_yaml(yaml, "add server")
        .map_err(|errors| errors.iter().map(ToString::to_string).collect::<Vec<_>>().join("; "))?;
    let of_site = config.sites.into_iter().flat_map(|s| s.routes).find_map(|r| match r.action {
        Action::Proxy(p) => Some((p.backends, p.backend_tls, p.server_socket, p.health)),
        _ => None,
    });
    let of_listener = config.tcp.into_iter().next().map(|t| (t.pool.backends, t.pool.backend_tls, t.pool.server_socket, t.pool.health));
    let (backends, tls, socket, health) = of_site.or(of_listener).ok_or("the line makes no server")?;
    let backend = backends.into_iter().next().ok_or("the line makes no server")?;
    Ok(ServerLine { backend, tls, socket, health, track: None, warnings: told(Severity::Warning) })
}

/// A word that the reader of the configuration takes as it is.
fn quoted(word: &str) -> Result<String, String> {
    if word.chars().any(char::is_control) {
        return Err(format!("a control character in {word:?}."));
    }
    Ok(format!("'{}'", word.replace('\'', r"'\''")))
}
