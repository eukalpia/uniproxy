//! Длительности HAProxy: число с необязательной единицей (`us`, `ms`, `s`, `m`, `h`, `d`).
//! Без единицы — миллисекунды. Результат — миллисекунды, целые.

use std::borrow::Cow;

/// The longest time that UniProxy takes: a hundred years.
pub const MAX_SECONDS: u64 = 100 * 365 * 86_400;

pub fn parse_ms(text: &str) -> Result<u64, String> {
    parse_ms_or_none(text)?.ok_or_else(|| format!("\"{text}\": нулевая длительность не переносится"))
}

/// Where HAProxy takes a number without a unit for seconds.
pub fn parse_seconds(text: &str) -> Result<u64, String> {
    parse_ms(&in_seconds(text))
}

/// `text` with the unit that it leaves out.
pub fn in_seconds(text: &str) -> Cow<'_, str> {
    let bare = !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit());
    if bare { Cow::Owned(format!("{text}s")) } else { Cow::Borrowed(text) }
}

/// The same where zero means that there is none.
pub fn parse_ms_or_none(text: &str) -> Result<Option<u64>, String> {
    let digits: String = text.chars().take_while(|c| c.is_ascii_digit()).collect();
    let unit = &text[digits.len()..];
    let bad = || format!("неверная длительность \"{text}\"");
    let n: u64 = digits.parse().map_err(|_| bad())?;
    let ms = match unit {
        "" | "ms" => Some(n),
        "us" => {
            if n.is_multiple_of(1000) {
                Some(n / 1000)
            } else {
                return Err(format!("\"{text}\": микросекунды должны делиться на 1000"));
            }
        }
        "s" => n.checked_mul(1_000),
        "m" => n.checked_mul(60_000),
        "h" => n.checked_mul(3_600_000),
        "d" => n.checked_mul(86_400_000),
        _ => return Err(bad()),
    }
    .ok_or_else(bad)?;
    if ms > MAX_SECONDS * 1000 {
        return Err(format!("\"{text}\": длиннее 100 лет"));
    }
    Ok((ms > 0).then_some(ms))
}

/// Запись для YAML: наибольшая единица, которая делит значение точно.
pub fn format_ms(ms: u64) -> String {
    if ms.is_multiple_of(3_600_000) {
        format!("{}h", ms / 3_600_000)
    } else if ms.is_multiple_of(60_000) {
        format!("{}m", ms / 60_000)
    } else if ms.is_multiple_of(1_000) {
        format!("{}s", ms / 1_000)
    } else {
        format!("{ms}ms")
    }
}
