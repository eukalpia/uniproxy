//! Типизированные значения конфига: длительности, размеры, скорости, адреса, порты,
//! веса и алгоритмы балансировки.
//!
//! Функции принимают текст скаляра и возвращают значение или `ValueError`.
//! Позицию в файле добавляет вызывающий код.

use crate::model::*;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use uniproxy_addr::{BadUnixAddr, UnixAddr};

/// Ошибка разбора значения: сообщение и необязательная подсказка.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValueError {
    pub message: String,
    pub hint: Option<String>,
}

impl ValueError {
    fn new(message: impl Into<String>) -> Self {
        ValueError {
            message: message.into(),
            hint: None,
        }
    }

    fn with_hint(message: impl Into<String>, hint: impl Into<String>) -> Self {
        ValueError {
            message: message.into(),
            hint: Some(hint.into()),
        }
    }
}

const DURATION_HINT: &str = "допустимо: 100ms, 5s, 1m, 1h";
const SIZE_HINT: &str = "допустимо: 512b, 16k, 1m, 2g";
const SPEED_HINT: &str = "формат: 10m/s, 600m/h или 64k/100ms";
const RATE_HINT: &str = "формат: 100/s per ip или 1000/m per header:x-api-key";
const ADDRESS_HINT: &str = "формат: host:port, [v6]:port, :port или unix:/путь";

/// Делит текст на ведущие цифры и хвост. Возвращает `None`, если цифр нет.
fn split_digits(s: &str) -> Option<(&str, &str)> {
    let end = s.bytes().take_while(u8::is_ascii_digit).count();
    if end == 0 {
        None
    } else {
        Some((&s[..end], &s[end..]))
    }
}

/// Проверяет ведущие нули. Возвращает подсказку с верной записью числа.
fn leading_zero_error(digits: &str, suffix: &str) -> Option<ValueError> {
    if digits.len() > 1 && digits.starts_with('0') {
        let trimmed = digits.trim_start_matches('0');
        let fixed = if trimmed.is_empty() { "0" } else { trimmed };
        return Some(ValueError::with_hint(
            "",
            format!("напишите {fixed}{suffix}"),
        ));
    }
    None
}

/// `100ms`, `5s`, `1m`, `1h`. Голые числа не принимаются.
pub fn parse_close_spread(s: &str) -> Result<CloseSpread, ValueError> {
    if s == "never" { Ok(CloseSpread::Never) } else { parse_duration(s).map(CloseSpread::Over) }
}

/// Upper bound on any configured duration (100 years in milliseconds): well above any
/// operational timeout or TTL, and small enough that `Instant::now() + d` cannot overflow.
const MAX_DURATION_MS: u64 = 100 * 365 * 86_400_000;

/// A duration that may be long, as that of a cookie: also `30d`.
pub fn parse_long_duration(s: &str) -> Result<Duration, ValueError> {
    match s.strip_suffix('d').and_then(|days| days.parse::<u64>().ok()).and_then(|days| days.checked_mul(24)) {
        Some(hours) if !s.starts_with('0') && !s.starts_with('+') => parse_duration(&format!("{hours}h")),
        _ => parse_duration(s),
    }
}

pub fn parse_duration(s: &str) -> Result<Duration, ValueError> {
    let Some((digits, suffix)) = split_digits(s) else {
        return Err(ValueError::with_hint(
            format!("неверная длительность \"{s}\""),
            DURATION_HINT,
        ));
    };
    let unit_ms: u64 = match suffix {
        "ms" => 1,
        "s" => 1000,
        "m" => 60_000,
        "h" => 3_600_000,
        "" => {
            return Err(ValueError::with_hint(
                format!("неверная длительность \"{s}\""),
                "укажите единицу: ms, s, m или h, например 5s",
            ));
        }
        _ => {
            return Err(ValueError::with_hint(
                format!("неверная длительность \"{s}\""),
                DURATION_HINT,
            ));
        }
    };
    if let Some(mut e) = leading_zero_error(digits, suffix) {
        e.message = format!("ведущие нули недопустимы: \"{s}\"");
        return Err(e);
    }
    let too_large = || ValueError::new(format!("длительность слишком большая: \"{s}\""));
    let n: u64 = digits.parse().map_err(|_| too_large())?;
    let ms = n.checked_mul(unit_ms).ok_or_else(too_large)?;
    if ms == 0 {
        return Err(ValueError::new("длительность должна быть больше 0"));
    }
    if ms > MAX_DURATION_MS {
        return Err(too_large());
    }
    Ok(Duration::from_millis(ms))
}

/// `512b`, `16k`, `1m`, `2g` (двоичные единицы). Голые числа не принимаются.
pub fn parse_size(s: &str) -> Result<ByteSize, ValueError> {
    let size = parse_size_any(s)?;
    if size.0 == 0 {
        return Err(ValueError::new("размер должен быть больше 0"));
    }
    Ok(size)
}

/// As [`parse_size`], and zero is a size too: `header_table_size: 0` is legal in HTTP/2.
fn parse_size_any(s: &str) -> Result<ByteSize, ValueError> {
    let Some((digits, suffix)) = split_digits(s) else {
        return Err(ValueError::with_hint(
            format!("неверный размер \"{s}\""),
            SIZE_HINT,
        ));
    };
    let mult: u64 = match suffix {
        "b" => 1,
        "k" => 1 << 10,
        "m" => 1 << 20,
        "g" => 1 << 30,
        "" => {
            return Err(ValueError::with_hint(
                format!("неверный размер \"{s}\""),
                "укажите единицу: b, k, m или g, например 16k",
            ));
        }
        _ => {
            return Err(ValueError::with_hint(
                format!("неверный размер \"{s}\""),
                SIZE_HINT,
            ));
        }
    };
    if let Some(mut e) = leading_zero_error(digits, suffix) {
        e.message = format!("ведущие нули недопустимы: \"{s}\"");
        return Err(e);
    }
    let too_large = || ValueError::new(format!("размер слишком большой: \"{s}\""));
    let n: u64 = digits.parse().map_err(|_| too_large())?;
    let bytes = n.checked_mul(mult).ok_or_else(too_large)?;
    Ok(ByteSize(bytes))
}

/// `10m/s`, `600m/h`, `64k/100ms`: столько байт за такое время.
pub fn parse_speed(s: &str) -> Result<(ByteSize, Duration), ValueError> {
    let (size, period) = s.split_once('/').ok_or_else(|| ValueError::with_hint(format!("неверная скорость \"{s}\""), SPEED_HINT))?;
    let period = match period {
        "s" | "m" | "h" => parse_duration(&format!("1{period}")),
        _ => parse_duration(period),
    };
    Ok((parse_size(size)?, period?))
}

/// `100/s per ip`, `1000/m per header:x-api-key`.
pub fn parse_rate(s: &str) -> Result<RateLimit, ValueError> {
    let format_error = || ValueError::with_hint(format!("неверная скорость \"{s}\""), RATE_HINT);
    let (rate, key_text) = s.split_once(" per ").ok_or_else(format_error)?;
    let (count_text, unit_text) = rate.split_once('/').ok_or_else(format_error)?;
    let period = match unit_text {
        "s" => Period::Second,
        "m" => Period::Minute,
        "h" => Period::Hour,
        _ => return Err(format_error()),
    };
    let Some((digits, "")) = split_digits(count_text) else {
        return Err(format_error());
    };
    if let Some(mut e) = leading_zero_error(digits, "") {
        e.message = format!("ведущие нули недопустимы: \"{count_text}\"");
        return Err(e);
    }
    let count: u32 = digits.parse().map_err(|_| {
        ValueError::new(format!(
            "количество запросов слишком большое: \"{count_text}\""
        ))
    })?;
    if count == 0 {
        return Err(ValueError::new("количество запросов должно быть больше 0"));
    }
    let key = if key_text == "ip" {
        RateKey::Ip
    } else if let Some(name) = key_text.strip_prefix("header:") {
        RateKey::Header(header_name(name)?)
    } else {
        return Err(format_error());
    };
    Ok(RateLimit { count, period, key })
}

/// Имя заголовка: буквы, цифры, `-`, `_`, `.`. Возвращается в нижнем регистре.
pub(crate) fn header_name(name: &str) -> Result<String, ValueError> {
    let ok = !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
    if ok {
        Ok(name.to_ascii_lowercase())
    } else {
        Err(ValueError::new(format!(
            "неверное имя заголовка \"{name}\""
        )))
    }
}

/// Порт: целое число от 1 до 65535 без ведущих нулей.
pub fn parse_port(s: &str) -> Result<u16, ValueError> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ValueError::new(format!(
            "порт должен быть целым числом от 1 до 65535: \"{s}\""
        )));
    }
    if let Some(mut e) = leading_zero_error(s, "") {
        e.message = format!("ведущие нули недопустимы: \"{s}\"");
        return Err(e);
    }
    match s.parse::<u32>() {
        Ok(n) if (1..=65535).contains(&n) => Ok(n as u16),
        _ => Err(ValueError::new(format!(
            "порт вне диапазона 1–65535: \"{s}\""
        ))),
    }
}

/// Вес бэкенда: целое число от 0 до 256.
pub fn parse_weight(s: &str) -> Result<u16, ValueError> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ValueError::new(format!(
            "вес должен быть целым числом от 0 до 256: \"{s}\""
        )));
    }
    if let Some(mut e) = leading_zero_error(s, "") {
        e.message = format!("ведущие нули недопустимы: \"{s}\"");
        return Err(e);
    }
    match s.parse::<u32>() {
        Ok(n) if n <= 256 => Ok(n as u16),
        _ => Err(ValueError::new(format!(
            "вес должен быть от 0 до 256: \"{s}\""
        ))),
    }
}

/// Размер в байтах (`64k`, `1m`) от `min` до `max` включительно.
pub fn parse_size_between(s: &str, name: &str, min: u64, max: u64) -> Result<u32, ValueError> {
    let ByteSize(n) = parse_size_any(s)?;
    if (min..=max).contains(&n) {
        return Ok(n as u32);
    }
    Err(ValueError::new(format!("{name} должен быть от {min} до {max} байт: \"{s}\"")))
}

/// Целое число в диапазоне `min..=max` без ведущих нулей, для ключа `name` в сообщении.
pub fn parse_count_in(s: &str, name: &str, min: u32, max: u32) -> Result<u32, ValueError> {
    bounded_count(s, name, min, max)
}

/// Целое число в диапазоне `min..=max` без ведущих нулей. `name` — ключ для сообщения.
fn bounded_count(s: &str, name: &str, min: u32, max: u32) -> Result<u32, ValueError> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ValueError::new(format!(
            "{name} должен быть целым числом от {min} до {max}: \"{s}\""
        )));
    }
    if let Some(mut e) = leading_zero_error(s, "") {
        e.message = format!("ведущие нули недопустимы: \"{s}\"");
        return Err(e);
    }
    match s.parse::<u32>() {
        Ok(n) if (min..=max).contains(&n) => Ok(n),
        _ => Err(ValueError::new(format!(
            "{name} должен быть от {min} до {max}: \"{s}\""
        ))),
    }
}

/// Версия PROXY protocol для бэкенда: `off`, `v1` или `v2`.
pub fn parse_proxy_protocol(s: &str) -> Result<ProxyProtocol, ValueError> {
    Ok(match s {
        "off" => ProxyProtocol::Off,
        "v1" => ProxyProtocol::V1,
        "v2" => ProxyProtocol::V2,
        _ => {
            return Err(ValueError::with_hint(
                format!("недопустимое значение \"{s}\""),
                "допустимо: off, v1, v2",
            ));
        }
    })
}

/// `cipher_order`: `client` или `server`.
pub fn parse_cipher_order(s: &str) -> Result<CipherOrder, ValueError> {
    [CipherOrder::Client, CipherOrder::Server]
        .into_iter()
        .find(|order| order.as_str() == s)
        .ok_or_else(|| ValueError::with_hint(format!("недопустимое значение \"{s}\""), "допустимо: client, server"))
}

/// `min_version` и `max_version`: `"1.2"` или `"1.3"`. TLS 1.0 и 1.1 названы отдельно: они
/// небезопасны и не поддерживаются, так что это не опечатка, которую стоит угадывать.
pub fn parse_tls_version(s: &str) -> Result<TlsVersion, ValueError> {
    Ok(match s {
        "1.2" => TlsVersion::Tls12,
        "1.3" => TlsVersion::Tls13,
        "1.0" | "1.1" => {
            return Err(ValueError::with_hint(
                format!("TLS {s} не поддерживается"),
                "TLS 1.0 и 1.1 небезопасны (RFC 8996); допустимо: \"1.2\", \"1.3\"",
            ));
        }
        _ => {
            return Err(ValueError::with_hint(
                format!("недопустимое значение \"{s}\""),
                "допустимо: \"1.2\", \"1.3\"",
            ));
        }
    })
}

/// `run.cpu_map`: `auto` или `off`.
pub fn parse_cpu_map(s: &str) -> Result<CpuMap, ValueError> {
    Ok(match s {
        "auto" => CpuMap::Auto,
        "off" => CpuMap::Off,
        _ => {
            return Err(ValueError::with_hint(
                format!("недопустимое значение \"{s}\""),
                "допустимо: auto, off",
            ));
        }
    })
}

/// Имя узла: до 63 символов из букв, цифр, `-` и `_` (как DNS-метка, configuration.txt `node`).
pub fn parse_node_name(s: &str) -> Result<String, ValueError> {
    if s.is_empty() || s.len() > 63 || !s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
        return Err(ValueError::with_hint(
            format!("недопустимое имя узла \"{s}\""),
            "до 63 символов: буквы, цифры, «-» и «_»",
        ));
    }
    Ok(s.to_string())
}

/// Идентификатор рабочего процесса (HAProxy `worker-id`): до 127 символов из букв, цифр, `.`, `:`, `-`, `_`.
pub fn parse_worker_id(s: &str) -> Result<String, ValueError> {
    if s.is_empty() || s.len() > 127 || !s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b':' | b'-' | b'_')) {
        return Err(ValueError::with_hint(
            format!("недопустимый worker_id \"{s}\""),
            "до 127 символов: буквы, цифры, «.», «:», «-» и «_»",
        ));
    }
    Ok(s.to_string())
}

/// Описание узла: непустой текст до 256 байт без управляющих символов.
pub fn parse_description(s: &str) -> Result<String, ValueError> {
    if s.is_empty() || s.len() > 256 || s.chars().any(char::is_control) {
        return Err(ValueError::new("описание: от 1 до 256 байт без управляющих символов"));
    }
    Ok(s.to_string())
}

/// Максимум соединений listener-а: от 1 до 10 000 000.
pub fn parse_max_connections(s: &str) -> Result<u32, ValueError> {
    bounded_count(s, "max_connections", 1, 10_000_000)
}

/// Новых соединений за секунду: от 1 до 10 000 000.
pub fn parse_per_second(s: &str) -> Result<u32, ValueError> {
    bounded_count(s, "max_connections_per_second", 1, 10_000_000)
}

/// Повторы подключения к бэкендам: от 0 до 10.
pub fn parse_retries(s: &str) -> Result<u32, ValueError> {
    bounded_count(s, "retries", 0, 10)
}

/// Диапазон адресов: `10.0.0.0/8`, `2001:db8::/32`, один адрес.
pub fn parse_ip_net(s: &str) -> Result<IpNet, ValueError> {
    let bad = |hint: &str| ValueError { message: format!("неверный диапазон адресов \"{s}\""), hint: Some(hint.into()) };
    let (addr, prefix) = s.split_once('/').map_or((s, None), |(a, p)| (a, Some(p)));
    let addr: std::net::IpAddr = addr.parse().map_err(|_| bad("например 10.0.0.0/8, 2001:db8::/32 или 192.0.2.7"))?;
    let width = if addr.is_ipv4() { 32 } else { 128 };
    let prefix = match prefix {
        None => width,
        Some(p) => p.parse().map_err(|_| bad(&format!("длина префикса — число от 0 до {width}")))?,
    };
    IpNet::new(addr, prefix).ok_or_else(|| bad(&format!("префикс от 0 до {width}, и за ним в адресе только нули")))
}

/// Имя алгоритма: какие есть, знает система.
pub fn parse_congestion(s: &str) -> Result<String, ValueError> {
    let is_name = |b: u8| b.is_ascii_alphanumeric() || b == b'_' || b == b'-';
    if s.is_empty() || s.len() > 15 || !s.bytes().all(is_name) {
        return Err(ValueError {
            message: format!("congestion_control: имя алгоритма, до 15 букв, цифр, \"-\" и \"_\", а не \"{s}\""),
            hint: Some("например: bbr или cubic".into()),
        });
    }
    Ok(s.to_string())
}

/// Пароль подписи пакетов. Сам он в сообщение не попадает.
pub fn parse_md5(s: &str) -> Result<crate::model::Secret, ValueError> {
    if s.is_empty() || s.len() > 80 {
        return Err(ValueError { message: format!("tcp_md5: пароль длиной от 1 до 80 байт, а не {}", s.len()), hint: None });
    }
    Ok(crate::model::Secret(s.to_string()))
}

/// Имя или номер пользователя или группы.
pub fn parse_account(s: &str) -> Result<String, ValueError> {
    let fits = !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'));
    match fits {
        true => Ok(s.to_string()),
        false => Err(ValueError::new(format!("неверное имя: \"{s}\""))),
    }
}

/// Права на файл в восьмеричном виде, как у `chmod`: `660`, `0600`.
pub fn parse_mode(s: &str) -> Result<u32, ValueError> {
    let digits = s.strip_prefix('0').filter(|rest| rest.len() == 3).unwrap_or(s);
    match u32::from_str_radix(digits, 8) {
        Ok(mode) if digits.len() == 3 && !digits.starts_with('+') => Ok(mode),
        _ => Err(ValueError::with_hint(
            format!("mode: ожидались права на файл, три восьмеричные цифры: \"{s}\""),
            "например 660 — владельцу и группе, 666 — всем",
        )),
    }
}

fn bad_unix(e: BadUnixAddr, s: &str) -> String {
    match e {
        BadUnixAddr::Empty => format!("у unix-сокета нет имени: \"{s}\""),
        BadUnixAddr::Relative => format!("unix-сокет должен задавать абсолютный путь: \"{s}\""),
        BadUnixAddr::TooLong => format!("имя unix-сокета не длиннее {} байт: \"{s}\"", uniproxy_addr::MOST),
        BadUnixAddr::Character(c) => format!("в имени unix-сокета не может быть {c:?}: \"{s}\""),
    }
}

/// Адрес: `:port`, `host:port`, `[v6]:port`, `unix:/путь`, `abns:имя`, `abnsz:имя`.
pub fn parse_address(s: &str) -> Result<Address, ValueError> {
    let format_error = || ValueError::with_hint(format!("неверный адрес \"{s}\""), ADDRESS_HINT);

    if let Some(unix) = UnixAddr::parse(s) {
        return unix.map(Address::Unix).map_err(|e| ValueError::new(bad_unix(e, s)));
    }

    if let Some(rest) = s.strip_prefix('[') {
        let (host, after) = rest.split_once(']').ok_or_else(format_error)?;
        let port_text = after.strip_prefix(':').ok_or_else(format_error)?;
        let ip: Ipv6Addr = host.parse().map_err(|_| format_error())?;
        let port = parse_port(port_text)?;
        return Ok(Address::Ip(SocketAddr::new(IpAddr::V6(ip), port)));
    }

    let colons = s.matches(':').count();
    if colons > 1 {
        return Err(ValueError::with_hint(
            format!("неверный адрес \"{s}\""),
            "IPv6 пишется в квадратных скобках: [::1]:80",
        ));
    }
    if let Some(port_text) = s.strip_prefix(':') {
        let port = parse_port(port_text)?;
        return Ok(Address::Any { port });
    }
    if colons == 0 {
        return Err(format_error());
    }
    let (host, port_text) = s.split_once(':').ok_or_else(format_error)?;
    let port = parse_port(port_text)?;
    if let Ok(v4) = host.parse::<Ipv4Addr>() {
        return Ok(Address::Ip(SocketAddr::new(IpAddr::V4(v4), port)));
    }
    if is_server_name(host) {
        return Ok(Address::Name {
            host: host.to_ascii_lowercase(),
            port,
        });
    }
    Err(format_error())
}

/// Имя сервера: как имя хоста, но и с подчёркиванием, как у служб Docker Compose (`my_app`).
pub(crate) fn is_server_name(host: &str) -> bool {
    is_host_name(&host.replace('_', "x"))
}

/// Имя хоста: метки из букв, цифр и дефиса, без дефиса в начале и конце метки.
pub(crate) fn is_host_name(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

/// Алгоритм балансировки: `round-robin`, `least-conn`, `random`, `source`, `uri`,
/// `header:<имя>`, `first`.
pub fn parse_balance(s: &str) -> Result<Balance, ValueError> {
    let words: Vec<&str> = s.split_whitespace().collect();
    let Some(&head) = words.first() else {
        return Err(ValueError::with_hint("пустой алгоритм балансировки", BALANCE_HINT));
    };
    let rest = &words[1..];
    let bad = |what: String| ValueError::with_hint(what, BALANCE_HINT);
    match head {
        "round-robin" | "least-conn" | "source" | "first" | "random" if !rest.is_empty() && head != "random" => {
            Err(bad(format!("у \"{head}\" нет параметров: \"{s}\"")))
        }
        "round-robin" => Ok(Balance::RoundRobin),
        "least-conn" => Ok(Balance::LeastConn),
        "source" => Ok(Balance::Source),
        "first" => Ok(Balance::First),
        "random" => match rest {
            [] => Ok(Balance::Random),
            ["draws", n] => {
                let n: u32 = n.parse().map_err(|_| bad(format!("draws: ожидалось целое число, а не \"{n}\"")))?;
                if (1..=32).contains(&n) {
                    Ok(Balance::RandomDraws(n))
                } else {
                    Err(bad(format!("draws должно быть от 1 до 32, а не {n}")))
                }
            }
            _ => Err(bad(format!("random: ожидалось \"random\" или \"random draws N\": \"{s}\""))),
        },
        "uri" => parse_uri_opts(rest).map(Balance::Uri).map_err(bad),
        "static-rr" if rest.is_empty() => Ok(Balance::StaticRr),
        "static-rr" => Err(bad(format!("у \"static-rr\" нет параметров: \"{s}\""))),
        "hash" => {
            let expr = s.trim()["hash".len()..].trim();
            if expr.is_empty() {
                return Err(bad("hash: нужно выражение, например \"hash src\"".into()));
            }
            Ok(Balance::Hash(expr.to_string()))
        }
        "rdp-cookie" | "rdp-cookie(" if rest.is_empty() => Ok(Balance::RdpCookie("mstshash".into())),
        _ if head.starts_with("rdp-cookie(") && rest.is_empty() => match head.strip_prefix("rdp-cookie(").and_then(|t| t.strip_suffix(')')) {
            Some(name) if !name.is_empty() => Ok(Balance::RdpCookie(name.to_string())),
            _ => Err(bad(format!("rdp-cookie(<имя>): \"{s}\""))),
        },
        _ => {
            if let Some(name) = head.strip_prefix("header:") {
                if !rest.is_empty() {
                    return Err(bad(format!("header:<имя> без параметров: \"{s}\"")));
                }
                Ok(Balance::Header(header_name(name)?))
            } else if let Some(name) = head.strip_prefix("url_param:") {
                if name.is_empty() || !rest.is_empty() {
                    return Err(bad(format!("url_param:<имя>: \"{s}\"")));
                }
                Ok(Balance::UrlParam(name.to_string()))
            } else if let Some(inner) = head.strip_prefix("hdr(").and_then(|t| t.strip_suffix(')')) {
                let name = header_name(inner)?;
                match rest {
                    [] => Ok(Balance::Header(name)),
                    ["use_domain_only"] => Ok(Balance::HeaderDomain(name)),
                    _ => Err(bad(format!("hdr(<имя>): после него только use_domain_only: \"{s}\""))),
                }
            } else {
                Err(bad(format!("неизвестный алгоритм балансировки \"{s}\"")))
            }
        }
    }
}

/// Whether a sample expression names a fetch that only an HTTP request has (`req.hdr`, `path`, ...):
/// a TCP listener has nothing to read it from.
pub fn reads_http(expr: &str) -> bool {
    const HTTP_ONLY: &[&str] = &["req.hdr", "hdr", "req.fhdr", "fhdr", "req.cook", "cook", "req.url", "url", "path", "req.uri", "req.body", "method", "url_param", "query", "req.ver", "req.hdr_names", "hdr_ip", "req.hdr_ip"];
    expr.split(|c: char| !(c.is_ascii_alphanumeric() || c == '.' || c == '_')).any(|w| HTTP_ONLY.contains(&w))
}

const BALANCE_HINT: &str = "допустимо: round-robin, static-rr, least-conn, random [draws N], source, uri [len N] [depth N] [whole] [path-only], url_param:<имя>, header:<имя> или hdr(<имя>) [use_domain_only], first, hash <выражение>, rdp-cookie[(<имя>)] (последние два только в tcp)";

/// Модификаторы `uri`: `len N`, `depth N`, `whole`, `path-only`, в любом порядке.
fn parse_uri_opts(words: &[&str]) -> Result<UriOpts, String> {
    let mut o = UriOpts::default();
    let mut i = 0;
    while i < words.len() {
        match words[i] {
            "whole" => o.whole = true,
            "path-only" => o.path_only = true,
            kw @ ("len" | "depth") => {
                let Some(v) = words.get(i + 1) else {
                    return Err(format!("uri {kw}: нужно число"));
                };
                let n: usize = v.parse().map_err(|_| format!("uri {kw}: ожидалось целое число, а не \"{v}\""))?;
                if n == 0 {
                    return Err(format!("uri {kw} должно быть больше нуля"));
                }
                if kw == "len" {
                    o.len = Some(n);
                } else {
                    o.depth = Some(n);
                }
                i += 1;
            }
            other => return Err(format!("uri: неизвестный параметр \"{other}\"")),
        }
        i += 1;
    }
    Ok(o)
}

/// Каталог ACME: `https://`-адрес без пробелов.
pub fn parse_acme_ca(s: &str) -> Result<String, ValueError> {
    if s.starts_with("https://")
        && s.len() > "https://".len()
        && !s.contains(char::is_whitespace)
        && !s.chars().any(char::is_control)
    {
        Ok(s.to_string())
    } else {
        Err(ValueError::with_hint(
            format!("неверный адрес каталога ACME \"{s}\""),
            "нужен https://-адрес, например https://acme-staging-v02.api.letsencrypt.org/directory",
        ))
    }
}

/// Непустой путь к каталогу.
pub fn parse_dir(s: &str) -> Result<std::path::PathBuf, ValueError> {
    if s.is_empty() {
        Err(ValueError::new("путь не может быть пустым"))
    } else if s.chars().any(char::is_control) {
        Err(ValueError::new("в пути не может быть управляющих символов"))
    } else {
        Ok(std::path::PathBuf::from(s))
    }
}

/// Режим обычного HTTP для сайта с HTTPS: `redirect` или `serve`.
pub fn parse_http_mode(s: &str) -> Result<crate::model::HttpMode, ValueError> {
    match s {
        "redirect" => Ok(crate::model::HttpMode::Redirect),
        "serve" => Ok(crate::model::HttpMode::Serve),
        _ => Err(ValueError::with_hint(format!("недопустимое значение \"{s}\""), "допустимо: redirect, serve")),
    }
}

/// `hash.method`: `rendezvous`, `map-based` или `consistent`.
pub fn parse_hash_method(s: &str) -> Result<HashMethod, ValueError> {
    match s {
        "rendezvous" => Ok(HashMethod::Rendezvous),
        "map-based" => Ok(HashMethod::MapBased),
        "consistent" => Ok(HashMethod::Consistent),
        _ => Err(ValueError::with_hint(
            format!("неизвестный метод хеширования \"{s}\""),
            "допустимо: rendezvous, map-based, consistent",
        )),
    }
}

/// `hash.key`: `name`, `id`, `id32`, `guid`, `addr` or `addr-port`.
pub fn parse_node_key(s: &str) -> Result<NodeKey, ValueError> {
    match s {
        "name" => Ok(NodeKey::Name),
        "id" => Ok(NodeKey::Id),
        "id32" => Ok(NodeKey::Id32),
        "guid" => Ok(NodeKey::Guid),
        "addr" => Ok(NodeKey::Addr),
        "addr-port" => Ok(NodeKey::AddrPort),
        _ => Err(ValueError::with_hint(format!("неизвестный ключ хеш-кольца \"{s}\""), "допустимо: name, id, id32, guid, addr, addr-port")),
    }
}

/// `hash.function`: `sdbm`, `djb2`, `wt6`, `crc32` или `none`.
pub fn parse_hash_function(s: &str) -> Result<HashFunction, ValueError> {
    match s {
        "sdbm" => Ok(HashFunction::Sdbm),
        "djb2" => Ok(HashFunction::Djb2),
        "wt6" => Ok(HashFunction::Wt6),
        "crc32" => Ok(HashFunction::Crc32),
        "none" => Ok(HashFunction::None),
        _ => Err(ValueError::with_hint(
            format!("неизвестная хеш-функция \"{s}\""),
            "допустимо: sdbm, djb2, wt6, crc32, none",
        )),
    }
}

/// `dns.accept`: `ipv4`, `ipv6`, both of them after a comma, or `auto`.
pub fn parse_accept_family(s: &str) -> Result<AcceptFamily, ValueError> {
    match s {
        "ipv4" => Ok(AcceptFamily::Ipv4),
        "ipv6" => Ok(AcceptFamily::Ipv6),
        "ipv4,ipv6" | "ipv6,ipv4" => Ok(AcceptFamily::Both),
        "auto" => Ok(AcceptFamily::Auto),
        _ => Err(ValueError::with_hint(format!("accept: неизвестное значение \"{s}\""), "ipv4, ipv6, \"ipv4,ipv6\" или auto")),
    }
}

/// `limits.http2.log_errors`: the words of `tune.h2.log-errors`.
pub fn parse_h2_errors(s: &str) -> Result<H2Errors, ValueError> {
    match s {
        "none" => Ok(H2Errors::None),
        "connection" => Ok(H2Errors::Connection),
        "stream" => Ok(H2Errors::Stream),
        _ => Err(ValueError::with_hint(format!("log_errors: неизвестное значение \"{s}\""), "none, connection или stream")),
    }
}

/// `run.unreliable_rules`: the words of `on-unreliable-rules`.
pub fn parse_unreliable_rules(s: &str) -> Result<UnreliableRules, ValueError> {
    match s {
        "notice" => Ok(UnreliableRules::Notice),
        "warn" => Ok(UnreliableRules::Warn),
        "ignore" => Ok(UnreliableRules::Ignore),
        _ => Err(ValueError::with_hint(format!("unreliable_rules: неизвестное значение \"{s}\""), "notice, warn или ignore")),
    }
}

/// `hash.affinity`: the words of HAProxy's `hash-preserve-affinity`.
pub fn parse_affinity(s: &str) -> Result<Affinity, ValueError> {
    match s {
        "maxconn" => Ok(Affinity::MaxConn),
        "always" => Ok(Affinity::Always),
        "maxqueue" => Ok(Affinity::MaxQueue),
        _ => Err(ValueError::with_hint(format!("affinity: неизвестное значение \"{s}\""), "maxconn, always или maxqueue")),
    }
}

/// `hash.balance_factor`: `0` выключает ограничение. Как в HAProxy (`cfgparse-listen.c`), иначе
/// значение должно быть больше 100: 1..=100 отвергается.
pub fn parse_hash_balance_factor(s: &str) -> Result<Option<u32>, ValueError> {
    let n: u32 = s
        .parse()
        .map_err(|_| ValueError::new(format!("balance_factor: ожидалось целое число, а не \"{s}\"")))?;
    match n {
        0 => Ok(None),
        1..=100 => Err(ValueError::with_hint(
            format!("balance_factor {n}: должно быть 0 или больше 100"),
            "150 означает, что сервер не получит больше 1.5 средней нагрузки",
        )),
        _ => Ok(Some(n)),
    }
}

/// Syslog level by its name, as HAProxy's `email-alert level` takes it.
pub fn parse_syslog_level(s: &str) -> Result<SyslogLevel, ValueError> {
    Ok(match s {
        "emerg" => SyslogLevel::Emerg,
        "alert" => SyslogLevel::Alert,
        "crit" => SyslogLevel::Crit,
        "err" => SyslogLevel::Err,
        "warning" => SyslogLevel::Warning,
        "notice" => SyslogLevel::Notice,
        "info" => SyslogLevel::Info,
        "debug" => SyslogLevel::Debug,
        _ => {
            return Err(ValueError::with_hint(
                format!("неизвестный уровень \"{s}\""),
                "emerg, alert, crit, err, warning, notice, info или debug",
            ));
        }
    })
}

/// Address of a mail sender or recipient: `local@domain`. It goes into SMTP commands and headers,
/// so anything that could end a line or a command, or that a header cannot hold, is refused.
pub fn parse_mail_address(s: &str) -> Result<String, ValueError> {
    let control_or_space = s.bytes().any(|b| b <= b' ' || b == 0x7f);
    let angle = s.bytes().any(|b| b == b'<' || b == b'>');
    let parts = s.split_once('@');
    let ok = !control_or_space
        && !angle
        && s.len() <= 254
        && matches!(parts, Some((local, domain)) if !local.is_empty() && !domain.is_empty() && !domain.contains('@'));
    if ok {
        return Ok(s.to_string());
    }
    Err(ValueError::with_hint(
        format!("неверный адрес почты \"{}\"", s.escape_debug()),
        "вида user@example.com, без пробелов, управляющих символов и угловых скобок",
    ))
}

/// Name that goes in `EHLO` and in `Message-ID`: a host name, letters, digits, `-` and `.`.
pub fn parse_mail_hostname(s: &str) -> Result<String, ValueError> {
    if is_host_name(s) {
        return Ok(s.to_string());
    }
    Err(ValueError::with_hint(format!("неверное имя хоста \"{}\"", s.escape_debug()), "буквы, цифры, «-» и точки"))
}
