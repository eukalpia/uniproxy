//! Нормализация имени хоста из заголовка `Host` или `:authority`.

/// Максимальная длина имени хоста после отбрасывания порта и точки. Длиннее — не совпадает.
pub const MAX_HOST_LEN: usize = 255;

/// Приводит `host` к виду, по которому ищется сайт, и складывает его в `buf`.
///
/// Делает: проверяет синтаксис хоста и порта (в скобках — только IPv6-литерал, порт — пустой
/// или `0..=65535`, в DNS/IPv4-имени только ASCII-буквы, цифры, `-`, `_` и непустые метки),
/// отбрасывает `:порт` (в том числе `[v6]:порт`), одну завершающую точку, переводит ASCII в
/// нижний регистр. Возвращает `None`, если имя пустое, длиннее `MAX_HOST_LEN` или невалидно.
/// Не аллоцирует.
pub fn host_name<'b>(host: &[u8], buf: &'b mut [u8; MAX_HOST_LEN]) -> Option<&'b [u8]> {
    let (name, is_ipv6) = strip_port(host)?;
    let name = if is_ipv6 {
        name
    } else {
        let name = name.strip_suffix(b".").unwrap_or(name);
        if !valid_reg_name(name) {
            return None;
        }
        name
    };
    if name.is_empty() || name.len() > MAX_HOST_LEN {
        return None;
    }
    let out = &mut buf[..name.len()];
    out.copy_from_slice(name);
    out.make_ascii_lowercase();
    Some(out)
}

/// Port syntax: empty (RFC 3986 `*DIGIT`) or 1..=5 ASCII digits in `0..=65535`.
fn valid_port(port: &[u8]) -> bool {
    if port.is_empty() {
        return true;
    }
    port.len() <= 5
        && port.iter().all(u8::is_ascii_digit)
        && port.iter().fold(0u32, |n, &d| n * 10 + u32::from(d - b'0')) <= 65_535
}

/// Non-empty dot-separated labels containing only ASCII alphanumerics, `-`, or `_`.
fn valid_reg_name(name: &[u8]) -> bool {
    !name.is_empty()
        && name.split(|&b| b == b'.').all(|label| {
            !label.is_empty()
                && label.iter().all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        })
}

/// Отбрасывает и валидирует порт. `[v6]` проверяется как IPv6-литерал и возвращается без скобок.
fn strip_port(host: &[u8]) -> Option<(&[u8], bool)> {
    if let Some(rest) = host.strip_prefix(b"[") {
        let end = rest.iter().position(|&b| b == b']')?;
        let inner = &rest[..end];
        std::str::from_utf8(inner).ok()?.parse::<std::net::Ipv6Addr>().ok()?;
        return match &rest[end + 1..] {
            [] => Some((inner, true)),
            [b':', port @ ..] if valid_port(port) => Some((inner, true)),
            _ => None,
        };
    }
    match host.iter().position(|&b| b == b':') {
        None => Some((host, false)),
        Some(colon) => valid_port(&host[colon + 1..]).then_some((&host[..colon], false)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn norm(h: &[u8]) -> Option<Vec<u8>> {
        let mut buf = [0u8; MAX_HOST_LEN];
        host_name(h, &mut buf).map(|s| s.to_vec())
    }

    #[test]
    fn normalizes_port_dot_and_case() {
        assert_eq!(norm(b"Example.COM.:443").as_deref(), Some(&b"example.com"[..]));
        assert_eq!(norm(b"Example.COM:443."), None);
        assert_eq!(norm(b"example.com:80@evil.com"), None);
        assert_eq!(norm(b"[example.com]"), None);
        assert_eq!(norm(b"intranet/.example.com"), None);
        assert_eq!(norm(b"[::1]:8080").as_deref(), Some(&b"::1"[..]));
        assert_eq!(norm(b"[::1]").as_deref(), Some(&b"::1"[..]));
        assert_eq!(norm(b"[::1]x"), None);
        assert_eq!(norm(b"[::1"), None);
        assert_eq!(norm(b"a:b:c"), None);
        assert_eq!(norm(b":80"), None);
        assert_eq!(norm(b"."), None);
    }
}
