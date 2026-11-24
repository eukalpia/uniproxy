//! Подозрительные пути: признаки того, что прокси и бэкенд понимают путь по-разному.

/// `true`, если путь может быть понят прокси и бэкендом по-разному.
///
/// Прокси сопоставляет маршруты по сырым байтам и не нормализует путь. Бэкенд может
/// нормализовать его сам, и тогда `/public/../admin` станет `/admin`, то есть обойдёт
/// правило, которое защищает `/admin`. Поэтому путь с такими признаками нужно отвергать
/// (HTTP-слой отвечает 400). Роутер тоже не выбирает маршрут для таких путей.
///
/// Признаки:
/// - сегмент `.` или `..` (включая `..;` и `.;`: часть до `;` — параметр матрицы в Tomcat);
/// - `%2e`, `%2f`, `%5c`, `%00` в любом регистре (закодированные `.`, `/`, `\` и NUL);
/// - сырые NUL и обратный слэш `\`;
/// - overlong UTF-8 для `/` и `\` сырыми байтами (`C0 AF`, `C1 9C`) и в процентной записи
///   (`%c0%af`, `%c1%9c`).
///
/// Пустые сегменты (`//`) и `%20` не считаются подозрительными.
pub fn is_suspicious_path(path: &[u8]) -> bool {
    if path.iter().any(|&b| b == 0 || b == b'\\') {
        return true;
    }
    if path
        .windows(2)
        .any(|w| w == [0xC0, 0xAF] || w == [0xC1, 0x9C])
    {
        return true;
    }
    if path
        .windows(3)
        .any(|w| w[0] == b'%' && is_encoded_special(w[1], w[2]))
    {
        return true;
    }
    if path.windows(6).any(|w| {
        w.eq_ignore_ascii_case(b"%c0%af") || w.eq_ignore_ascii_case(b"%c1%9c")
    }) {
        return true;
    }
    path.split(|&b| b == b'/').any(is_dot_segment)
}

fn is_encoded_special(hi: u8, lo: u8) -> bool {
    matches!(
        (hi.to_ascii_lowercase(), lo.to_ascii_lowercase()),
        (b'2', b'e') | (b'2', b'f') | (b'5', b'c') | (b'0', b'0')
    )
}

fn is_dot_segment(segment: &[u8]) -> bool {
    let name = match segment.iter().position(|&b| b == b';') {
        Some(i) => &segment[..i],
        None => segment,
    };
    name == b"." || name == b".."
}
