//! `server-template PREFIX NUM|LOW-HIGH FQDN[:port] [params]`: places for servers that are not
//! known in advance. The whole line becomes one backend entry with `replicas`: one place for each
//! address of the name, or for each SRV record (`_http._tcp.app`).

use super::server::{server_addr, server_params, Server};
use super::{server_from, Ctx, Proxy};
use crate::lexer::Word;
use uniproxy_config::model::{Address, Replicas};

/// Больше мест, чем `replicas` допускает (1000).
const MAX_PLACES: u32 = 1000;

pub(super) fn server_template(p: &mut Proxy, args: &[Word], line: usize, cx: &mut Ctx<'_>) {
    let [prefix, places, fqdn, rest @ ..] = args else {
        cx.diags.error(line, "server-template: нужны префикс, число мест и адрес (FQDN[:порт])");
        return;
    };
    let count = match places_count(&places.text) {
        Ok(n) => n,
        Err(msg) => {
            cx.diags.error(line, format!("server-template: {msg}"));
            return;
        }
    };
    let Some((mut params, rest)) = server_from::begin(p, rest, || p.default_server.clone(), line, cx) else { return };
    server_params(&mut params, rest, line, cx);
    let Some((addr, replicas)) = template_addr(&fqdn.text, None, count, line, cx) else {
        return;
    };
    // Места безымянные: use-server и cookie называют один сервер, а не место.
    cx.diags.warn(line, format!("server-template {}: имена мест не переносятся: use-server по ним не работает", prefix.text));
    if params.disabled == Some(true) {
        cx.diags.warn(line, format!("server-template \"{}\" отключён (disabled): пропущен", prefix.text));
    }
    p.servers.push(Server { name: prefix.text.clone(), addr: Some(addr), params, line, replicas });
}

/// `3` — три места, `1-3` — места с номерами 1, 2, 3.
fn places_count(text: &str) -> Result<u32, String> {
    let (low, high) = match text.split_once('-') {
        Some((lo, hi)) => {
            let lo = lo.parse::<u32>().map_err(|_| format!("неверный диапазон \"{text}\""))?;
            let hi = hi.parse::<u32>().map_err(|_| format!("неверный диапазон \"{text}\""))?;
            if lo < 1 || hi < lo {
                return Err(format!("диапазон \"{text}\": номера от 1 и по возрастанию"));
            }
            (lo, hi)
        }
        None => {
            let n = text.parse::<u32>().map_err(|_| format!("ожидалось число мест или диапазон, получено \"{text}\""))?;
            if n < 1 {
                return Err("число мест не меньше 1".into());
            }
            (1, n)
        }
    };
    let count = high - low + 1;
    if count > MAX_PLACES {
        return Err(format!("{count} мест: больше {MAX_PLACES} не переносится"));
    }
    Ok(count)
}

/// Адрес и то, как он занимает места. SRV-имя — без порта: порт берётся из записи.
fn template_addr(text: &str, port: Option<u16>, count: u32, line: usize, cx: &mut Ctx<'_>) -> Option<(Address, Replicas)> {
    let places = |n: u32| u16::try_from(n).unwrap_or(MAX_PLACES as u16);
    if text.starts_with('_') {
        let (srv, has_port) = match text.rsplit_once(':') {
            Some((host, _)) => (host, true),
            None => (text, false),
        };
        if has_port {
            cx.diags.error(line, format!("server-template: порт у SRV-имени \"{srv}\" не переносится: порт берётся из записи"));
            return None;
        }
        if !srv.contains("._") || !srv.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_')) {
            cx.diags.error(line, format!("server-template: неверное имя SRV \"{srv}\""));
            return None;
        }
        return Some((Address::Name { host: srv.to_ascii_lowercase(), port: 0 }, Replicas::Records(places(count))));
    }
    let addr = server_addr(text, port, line, cx)?;
    let replicas = match addr {
        Address::Name { .. } => Replicas::Addresses(places(count)),
        _ if count > 1 => {
            cx.diags.error(line, "server-template: у IP-адреса одно место: для нескольких мест нужно имя");
            return None;
        }
        _ => Replicas::One,
    };
    Some((addr, replicas))
}
