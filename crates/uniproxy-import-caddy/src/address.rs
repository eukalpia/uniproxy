//! The addresses of a site: `example.com`, `http://example.com`, `:8080`, `https://*.example.com:8443`.

use crate::options::Options;
use crate::values::has_placeholder;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Address {
    /// `Some(true)` for `https://`.
    pub https: Option<bool>,
    /// In lower case; `*` for all of them.
    pub host: String,
    pub port: Option<u16>,
}

pub fn parse(text: &str) -> Result<Address, String> {
    if has_placeholder(text) {
        return Err(format!("адрес {text}: подстановки в адресе сайта не переносятся, переменная окружения пишется {{$ИМЯ}}"));
    }
    let (https, rest) = match text.split_once("://") {
        Some(("http", rest)) => (Some(false), rest),
        Some(("https", rest)) => (Some(true), rest),
        Some((scheme, _)) => return Err(format!("адрес {text}: схемы {scheme} у сайта нет")),
        None => (None, text),
    };
    let rest = rest.strip_suffix('/').unwrap_or(rest);
    if rest.contains('/') {
        return Err(format!("адрес {text}: пути в адресе сайта быть не может, его задаёт handle"));
    }
    if rest.starts_with('[') || rest.matches(':').count() > 1 {
        return Err(format!("адрес {text}: сайт с адресом IPv6 вместо имени не переносится. Слушать этот адрес: bind"));
    }
    let (host, port) = match rest.split_once(':') {
        Some((host, port)) => (host, Some(port.parse::<u16>().ok().filter(|p| *p > 0).ok_or_else(|| format!("адрес {text}: порт \"{port}\""))?)),
        None => (rest, None),
    };
    let host = host.to_lowercase();
    if host.is_empty() && port.is_none() && https.is_none() {
        return Err("пустой адрес сайта".into());
    }
    let labels: Vec<&str> = host.split('.').collect();
    let has_star = |l: &&str| l.contains('*');
    if host != "*" && (labels[1..].iter().any(has_star) || (labels[0].contains('*') && labels[0] != "*")) {
        return Err(format!("адрес {text}: * бывает только первой меткой целиком: *.example.com"));
    }
    if !host.is_ascii() {
        return Err(format!("адрес {text}: имя не латиницей пишется в punycode (xn--…)"));
    }
    let is_label = |l: &&str| !l.is_empty() && l.len() <= 63 && !l.starts_with('-') && !l.ends_with('-') && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
    if !matches!(host.as_str(), "" | "*") && (host.len() > 253 || !labels.iter().skip(usize::from(labels[0] == "*")).all(is_label)) {
        return Err(format!("адрес {text}: \"{host}\" — не имя хоста"));
    }
    if host == "import" {
        return Err("сайт import: так в конфигурации UniProxy зовётся вставка сниппета".into());
    }
    Ok(Address { https, host: if host.is_empty() { "*".into() } else { host }, port })
}

impl Address {
    /// The port and whether TLS is spoken there. `has_tls`: the site has a `tls` of its own.
    pub fn place(&self, options: &Options, has_tls: bool) -> (u16, bool) {
        let port = self.port.unwrap_or(if self.https == Some(false) { options.http_port } else { options.https_port });
        let tls = match self.https {
            Some(https) => https,
            None if port == options.http_port => false,
            // An address without a name has a certificate only if it is told of one.
            None => self.host != "*" || port == options.https_port || has_tls,
        };
        (port, tls)
    }
}

pub fn is_ip(host: &str) -> bool {
    host.parse::<std::net::Ipv4Addr>().is_ok()
}

/// Addresses that mean something else to everybody, or nothing.
pub fn is_private(host: &str) -> bool {
    host.parse::<std::net::Ipv4Addr>().is_ok_and(|ip| {
        let [a, b, ..] = ip.octets();
        ip.is_private() || ip.is_loopback() || ip.is_link_local() || ip.is_multicast() || a == 0 || a >= 240 || (a == 100 && b & 0xc0 == 64)
    })
}

/// Names for which no public authority gives a certificate.
pub fn is_local(host: &str) -> bool {
    host == "localhost" || [".localhost", ".local", ".internal", ".home.arpa"].iter().any(|end| host.ends_with(end))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn where_a_site_is() {
        let options = Options::default();
        for (text, host, port, tls) in [
            ("example.com", "example.com", 443, true),
            ("http://Example.com", "example.com", 80, false),
            ("example.com:80", "example.com", 80, false),
            ("example.com:8443", "example.com", 8443, true),
            ("https://*.example.com", "*.example.com", 443, true),
            (":80", "*", 80, false),
            (":8080", "*", 8080, false),
            (":443", "*", 443, true),
            ("http://", "*", 80, false),
            ("localhost:3000", "localhost", 3000, true),
            ("http://localhost:3000/", "localhost", 3000, false),
        ] {
            let a = parse(text).unwrap();
            assert_eq!((a.host.as_str(), a.place(&options, false)), (host, (port, tls)), "{text}");
        }
        assert_eq!(parse(":8443").unwrap().place(&options, true), (8443, true));
        for text in ["", "a.com/b", "ftp://a", "a:0", "a:x", "a.*.com", "x*.com", "[::1]:80", "{host}", "a_b.com", "-a.com", "a..com", "$x"] {
            assert!(parse(text).is_err(), "{text}");
        }
    }
}
