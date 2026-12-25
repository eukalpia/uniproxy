//! `option forwardfor [except NET] [header NAME] [if-none]` (configuration.txt, `option forwardfor`).
//! HAProxy reads it from the frontend and from the backend of a request (`http_handle_xff_header` in
//! http_ext.c); the routes turn it into rules, see `routes/forwardfor.rs`.

use super::{Ctx, Proxy};
use crate::lexer::Word;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Xff {
    /// The network whose clients get no header (`except`), as written.
    pub except: Option<String>,
    /// `header NAME` in lower case; `None` is X-Forwarded-For.
    pub header: Option<String>,
    pub if_none: bool,
    pub line: usize,
}

pub(super) fn option(p: &mut Proxy, rest: &[Word], line: usize, cx: &mut Ctx<'_>, inherited: bool) {
    if rest.is_empty() && !inherited {
        // The form that needs nothing: UniProxy does it itself, and its limit is the one to know.
        cx.diags.warn(
            line,
            "option forwardfor: UniProxy сам пишет X-Forwarded-For с адресом клиента, а заголовок клиента передаёт только из trusted_proxies. Если перед этим прокси стоит другой прокси, задайте trusted_proxies, иначе его X-Forwarded-For будет отброшен",
        );
    }
    let mut xff = Xff { except: None, header: None, if_none: false, line };
    let mut words = rest.iter();
    while let Some(word) = words.next() {
        match word.text.as_str() {
            "except" => {
                let Some(net) = words.next() else {
                    cx.diags.error(line, "option forwardfor except: нужна сеть");
                    return;
                };
                if !valid_network(&net.text) {
                    cx.diags.error(line, format!("option forwardfor except: \"{}\" не сеть", net.text));
                    return;
                }
                xff.except = Some(net.text.clone());
            }
            "header" => {
                let Some(name) = words.next() else {
                    cx.diags.error(line, "option forwardfor header: нужно имя заголовка");
                    return;
                };
                if !super::http_rules::valid_header_name(&name.text) {
                    cx.diags.error(line, format!("option forwardfor header: \"{}\" не имя заголовка", name.text));
                    return;
                }
                xff.header = Some(name.text.to_ascii_lowercase());
            }
            "if-none" => xff.if_none = true,
            other => {
                cx.diags.error(line, format!("option forwardfor: неизвестный аргумент \"{other}\""));
                return;
            }
        }
    }
    p.xff = Some(xff);
}

/// `ADDR` or `ADDR/PREFIX` with a prefix that fits the address.
fn valid_network(text: &str) -> bool {
    let (addr, prefix) = match text.split_once('/') {
        Some((a, p)) => (a, Some(p)),
        None => (text, None),
    };
    let Ok(ip) = addr.parse::<std::net::IpAddr>() else { return false };
    let max = if ip.is_ipv4() { 32 } else { 128 };
    match prefix {
        None => true,
        Some(p) => p.parse::<u8>().is_ok_and(|n| n <= max),
    }
}

#[cfg(test)]
mod tests {
    use super::valid_network;

    #[test]
    fn networks_are_addresses_with_a_fitting_prefix() {
        assert!(valid_network("127.0.0.1"));
        assert!(valid_network("10.0.0.0/8"));
        assert!(valid_network("::1/128"));
        assert!(!valid_network("10.0.0.0/33"));
        assert!(!valid_network("example.com"));
    }
}
