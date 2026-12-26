//! The addresses of `reverse_proxy`.

/// How a server is spoken to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Speaks {
    #[default]
    Http,
    Https,
    /// HTTP/2 without TLS.
    H2c,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Upstream {
    /// `host:port`, or `unix:/path`.
    pub addr: String,
    /// The host, and the port if it is not that of the scheme; empty for a socket.
    pub host: String,
    pub speaks: Speaks,
    /// The address names no scheme.
    pub bare: bool,
}

/// The servers that one word stands for: a range of ports is as many as it has.
pub fn parse(text: &str) -> Result<Vec<Upstream>, String> {
    if crate::values::has_placeholder(text) {
        return Err(format!("адрес {text}: подстановки в адресе сервера не переносятся"));
    }
    let bad = || format!("адрес сервера \"{text}\" не разбирается");
    for (prefix, speaks) in [("unix+h2c/", Speaks::H2c), ("unix/", Speaks::Http)] {
        if let Some(path) = text.strip_prefix(prefix) {
            if !path.starts_with('/') {
                return Err(format!("адрес {text}: путь сокета пишется целиком, от /"));
            }
            return Ok(vec![Upstream { addr: format!("unix:{path}"), host: String::new(), speaks, bare: speaks == Speaks::Http }]);
        }
    }
    let (scheme, rest) = match text.split_once("://") {
        Some((scheme, rest)) => (Some(scheme), rest),
        None => (None, text.strip_prefix("tcp/").unwrap_or(text)),
    };
    let speaks = match scheme {
        None | Some("http") => Speaks::Http,
        Some("https") => Speaks::Https,
        Some("h2c") => Speaks::H2c,
        Some(other) => return Err(format!("адрес {text}: схемы {other} нет, бывают http, https и h2c")),
    };
    let rest = rest.strip_suffix('/').unwrap_or(rest);
    if rest.contains(['/', '?', '#']) {
        return Err(format!("адрес {text}: пути в адресе сервера быть не может, его задаёт rewrite"));
    }
    let default = if speaks == Speaks::Https { 443 } else { 80 };
    let (host, ports) = match rest.strip_prefix('[') {
        Some(inner) => {
            let (host, after) = inner.split_once(']').ok_or_else(bad)?;
            host.parse::<std::net::Ipv6Addr>().map_err(|_| bad())?;
            (format!("[{host}]"), after.strip_prefix(':'))
        }
        None => match rest.rsplit_once(':') {
            Some((host, port)) => (host.to_owned(), Some(port)),
            None => (rest.to_owned(), None),
        },
    };
    // (`:8080` is this machine.)
    let host = if host.is_empty() && ports.is_some() { "localhost".to_owned() } else { host };
    if host.is_empty() {
        return Err(bad());
    }
    let number = |p: &str| p.parse::<u16>().ok().filter(|p| *p > 0).ok_or_else(bad);
    let ports = match ports {
        None => default..=default,
        Some(range) => match range.split_once('-') {
            Some((from, to)) => number(from)?..=number(to)?,
            None => number(range)?..=number(range)?,
        },
    };
    if ports.is_empty() || ports.len() > 500 {
        return Err(format!("адрес {text}: портов в диапазоне от 1 до 500"));
    }
    let of = |port: u16| Upstream {
        addr: format!("{host}:{port}"),
        host: if port == default { host.clone() } else { format!("{host}:{port}") },
        speaks,
        bare: scheme.is_none(),
    };
    Ok(ports.map(of).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addrs(text: &str) -> Vec<String> {
        parse(text).unwrap().into_iter().map(|u| format!("{:?} {} {}", u.speaks, u.addr, u.host)).collect()
    }

    #[test]
    fn every_form() {
        assert_eq!(addrs("app"), ["Http app:80 app"]);
        assert_eq!(addrs("app:8080"), ["Http app:8080 app:8080"]);
        assert_eq!(addrs(":9000"), ["Http localhost:9000 localhost:9000"]);
        assert_eq!(addrs("https://api.test"), ["Https api.test:443 api.test"]);
        assert_eq!(addrs("h2c://grpc:50051"), ["H2c grpc:50051 grpc:50051"]);
        assert_eq!(addrs("unix//run/app.sock"), ["Http unix:/run/app.sock "]);
        assert_eq!(addrs("unix+h2c//run/app.sock"), ["H2c unix:/run/app.sock "]);
        assert_eq!(addrs("[::1]:81"), ["Http [::1]:81 [::1]:81"]);
        assert_eq!(addrs("a:1-3"), ["Http a:1 a:1", "Http a:2 a:2", "Http a:3 a:3"]);
        for text in ["", "a:0", "a:99999", "a:3-1", "ftp://a", "http://a/b", "{x.y}:80", "unix/run", "[::1", "a:1-900"] {
            assert!(parse(text).is_err(), "{text}");
        }
    }
}
