//! Нормализация имени хоста из заголовка `Host` или `:authority`.

/// Максимальная длина имени хоста после отбрасывания порта и точки. Длиннее — не совпадает.
pub(crate) const MAX_HOST_LEN: usize = 255;

/// Приводит `host` к виду, по которому ищется сайт, и складывает его в `buf`.
///
/// Делает: отбрасывает `:порт` (в том числе `[v6]:порт`), одну завершающую точку,
/// переводит ASCII в нижний регистр. Возвращает `None`, если имя пустое, длиннее
/// `MAX_HOST_LEN` или не разбирается (например, голый IPv6 без скобок). Не аллоцирует.
pub(crate) fn normalize<'b>(host: &[u8], buf: &'b mut [u8; MAX_HOST_LEN]) -> Option<&'b [u8]> {
    let name = strip_port(host)?;
    let name = name.strip_suffix(b".").unwrap_or(name);
    if name.is_empty() || name.len() > MAX_HOST_LEN {
        return None;
    }
    let out = &mut buf[..name.len()];
    out.copy_from_slice(name);
    out.make_ascii_lowercase();
    Some(out)
}

/// Отбрасывает порт. `[v6]` возвращает без скобок. Голый список с двоеточиями — `None`.
fn strip_port(host: &[u8]) -> Option<&[u8]> {
    if let Some(rest) = host.strip_prefix(b"[") {
        let end = rest.iter().position(|&b| b == b']')?;
        return match &rest[end + 1..] {
            [] => Some(&rest[..end]),
            [b':', ..] => Some(&rest[..end]),
            _ => None,
        };
    }
    match host.iter().position(|&b| b == b':') {
        None => Some(host),
        Some(colon) => {
            // Второе двоеточие означает голый IPv6 без скобок или мусор: не сопоставляем.
            if host[colon + 1..].contains(&b':') {
                None
            } else {
                Some(&host[..colon])
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn norm(h: &[u8]) -> Option<Vec<u8>> {
        let mut buf = [0u8; MAX_HOST_LEN];
        normalize(h, &mut buf).map(|s| s.to_vec())
    }

    #[test]
    fn normalizes_port_dot_and_case() {
        assert_eq!(norm(b"Example.COM:443.").as_deref(), Some(&b"example.com"[..]));
        assert_eq!(norm(b"[::1]:8080").as_deref(), Some(&b"::1"[..]));
        assert_eq!(norm(b"[::1]").as_deref(), Some(&b"::1"[..]));
        assert_eq!(norm(b"[::1]x"), None);
        assert_eq!(norm(b"[::1"), None);
        assert_eq!(norm(b"a:b:c"), None);
        assert_eq!(norm(b":80"), None);
        assert_eq!(norm(b"."), None);
    }
}
