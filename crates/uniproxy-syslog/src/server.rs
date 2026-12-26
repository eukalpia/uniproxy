//! A syslog server as it is written, and the addresses that its name has.

use std::collections::HashMap;
use std::fmt;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use crate::directive::DEFAULT_PORT;
use crate::error::{Error, config};

/// The longest name that DNS has.
const LONGEST_NAME: usize = 253;

/// `host[:port]`, `ip`, `[ip]:port`; the port defaults to 514. To read it asks nobody: the system may take many
/// seconds for a name, and whether it knows one is no question of the configuration.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Server {
    host: Host,
    family: Family,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum Host {
    Addr(SocketAddr),
    Name(String, u16),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Family {
    Any,
    V4,
    V6,
}

impl Family {
    fn has(self, addr: &SocketAddr) -> bool {
        match self {
            Family::Any => true,
            Family::V4 => addr.is_ipv4(),
            Family::V6 => addr.is_ipv6(),
        }
    }
}

impl From<SocketAddr> for Server {
    fn from(addr: SocketAddr) -> Server {
        Server { host: Host::Addr(addr), family: Family::Any }
    }
}

impl fmt::Display for Server {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.host {
            Host::Addr(addr) => addr.fmt(f),
            Host::Name(name, port) => write!(f, "{name}:{port}"),
        }
    }
}

impl Server {
    pub(crate) fn parse(spec: &str, family: Family) -> Result<Server, Error> {
        let addr = spec.parse().ok().or_else(|| spec.parse::<IpAddr>().ok().map(|ip| SocketAddr::new(ip, DEFAULT_PORT)));
        if let Some(addr) = addr {
            if !family.has(&addr) {
                return Err(config(format!("'{spec}' has no address of the requested family")));
            }
            return Ok(Server { host: Host::Addr(addr), family });
        }
        let (name, port) = match spec.rsplit_once(':') {
            Some((name, port)) => (name, port.parse().map_err(|_| config(format!("'{spec}': '{port}' is not a port")))?),
            None => (spec, DEFAULT_PORT),
        };
        let is_name = (1..=LONGEST_NAME).contains(&name.len()) && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.') || !b.is_ascii());
        if !is_name {
            return Err(config(format!("'{spec}' is neither an address nor the name of a host")));
        }
        Ok(Server { host: Host::Name(name.to_owned(), port), family })
    }

    /// The address, if it is written as one.
    pub fn addr(&self) -> Option<SocketAddr> {
        match self.host {
            Host::Addr(addr) => Some(addr),
            Host::Name(..) => None,
        }
    }

    /// Asks the system for the addresses of the name, however long that takes.
    fn look_up(&self) -> Result<Vec<SocketAddr>, String> {
        let (name, port) = match &self.host {
            Host::Addr(addr) => return Ok(vec![*addr]),
            Host::Name(name, port) => (name, *port),
        };
        let all = (name.as_str(), port).to_socket_addrs().map_err(|e| format!("cannot resolve '{name}': {e}"))?;
        let all: Vec<SocketAddr> = all.filter(|a| self.family.has(a)).collect();
        if all.is_empty() { Err(format!("'{name}' has no address of the requested family")) } else { Ok(all) }
    }
}

/// The addresses of the servers that are named, looked up before their targets are opened.
#[derive(Debug, Clone, Default)]
pub struct Found(HashMap<Server, Result<Vec<SocketAddr>, String>>);

impl Found {
    /// Asks for all names at the same time, and waits `within` at most.
    pub fn look_up(servers: impl IntoIterator<Item = Server>, within: Duration) -> Found {
        let mut found = HashMap::new();
        let (tell, told) = mpsc::channel();
        for server in servers.into_iter().filter(|s| s.addr().is_none()) {
            if found.contains_key(&server) {
                continue;
            }
            found.insert(server.clone(), Err(format!("the name of {server} was not found within {within:?}")));
            let tell = tell.clone();
            let ask = move || {
                let addrs = server.look_up();
                let _ = tell.send((server, addrs));
            };
            // (Without a thread it stays unknown.)
            let _ = thread::Builder::new().name("syslog-names".into()).spawn(ask);
        }
        drop(tell);
        let until = Instant::now() + within;
        while let Ok((server, addrs)) = told.recv_timeout(until.saturating_duration_since(Instant::now())) {
            found.insert(server, addrs);
        }
        Found(found)
    }

    /// The addresses of `server`, or why they are not known.
    pub fn of(&self, server: &Server) -> Result<Vec<SocketAddr>, &str> {
        match (server.addr(), self.0.get(server)) {
            (Some(addr), _) => Ok(vec![addr]),
            (None, Some(known)) => known.clone().map_err(|_| known.as_ref().err().map_or("", String::as_str)),
            (None, None) => Err("nobody has asked for its name"),
        }
    }
}

/// Where a thread connects to that has the time to look a name up.
#[derive(Debug)]
pub(crate) struct Addresses {
    server: Server,
    known: Vec<SocketAddr>,
}

impl Addresses {
    pub fn new(server: Server, known: Vec<SocketAddr>) -> Addresses {
        Addresses { server, known }
    }

    /// Asks for the name if it is not known yet.
    pub fn get(&mut self) -> Result<&[SocketAddr], String> {
        if self.known.is_empty() {
            self.known = self.server.look_up()?;
        }
        Ok(&self.known)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn server(spec: &str) -> Result<Server, String> {
        Server::parse(spec, Family::Any).map_err(|e| e.to_string())
    }

    #[test]
    fn a_name_is_read_without_asking_for_it() {
        for (spec, is) in [("logs.example", "logs.example:514"), ("logs_1.example:6514", "logs_1.example:6514"), ("::1", "[::1]:514"), ("1.2.3.4:5", "1.2.3.4:5")] {
            assert_eq!(server(spec).unwrap().to_string(), is);
        }
        for bad in ["", ":514", "a b", "logs.example:", "logs.example:x", "logs.example:70000", "[::1", "a/b", &"a".repeat(254)] {
            assert!(server(bad).is_err(), "{bad}");
        }
        assert!(Server::parse("1.2.3.4", Family::V6).is_err());
    }

    #[test]
    fn names_are_found_together_and_nobody_is_waited_for_long() {
        let [here, nowhere, addr] = ["localhost:1", "no-such-host.invalid", "1.2.3.4"].map(|s| server(s).unwrap());
        let found = Found::look_up([here.clone(), nowhere.clone(), addr.clone(), here.clone()], Duration::from_secs(20));
        assert!(found.of(&here).unwrap().iter().all(|a| a.ip().is_loopback() && a.port() == 1));
        assert!(found.of(&nowhere).unwrap_err().contains("no-such-host.invalid"));
        assert_eq!(found.of(&addr).unwrap(), ["1.2.3.4:514".parse().unwrap()]);
        // Nobody has the time to answer.
        let late = Found::look_up([nowhere.clone()], Duration::ZERO);
        assert!(late.of(&nowhere).unwrap_err().contains("within"));
    }
}
