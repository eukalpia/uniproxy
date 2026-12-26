//! Durations of Go, with the days that Caddy adds: `1h30m`, `500ms`, `1.5s`, `1d`.

/// In milliseconds; what is shorter counts as one. `None`: it is no duration, or a negative one.
pub fn millis(text: &str) -> Option<u64> {
    if text == "0" {
        return Some(0);
    }
    let mut total: u128 = 0;
    let mut rest = text.strip_prefix('+').unwrap_or(text);
    if rest.is_empty() {
        return None;
    }
    while !rest.is_empty() {
        let digits = rest.find(|c: char| !(c.is_ascii_digit() || c == '.')).filter(|n| *n > 0)?;
        let (number, after) = rest.split_at(digits);
        let end = after.find(|c: char| c.is_ascii_digit() || c == '.').unwrap_or(after.len());
        let (unit, left) = after.split_at(end);
        // In microseconds, so that parts of a unit are not lost.
        let scale: u128 = match unit {
            "ns" => 0,
            "us" | "µs" | "μs" => 1,
            "ms" => 1_000,
            "s" => 1_000_000,
            "m" => 60_000_000,
            "h" => 3_600_000_000,
            "d" => 86_400_000_000,
            _ => return None,
        };
        let (whole, part) = number.split_once('.').unwrap_or((number, ""));
        let whole: u128 = if whole.is_empty() { 0 } else { whole.parse().ok()? };
        let part: u128 = if part.is_empty() { 0 } else { format!("{part:0<6}").get(..6)?.parse().ok()? };
        total = total.checked_add(whole.checked_mul(scale)?)?.checked_add(scale * part / 1_000_000)?;
        rest = left;
    }
    // (A hundred years are enough for anybody.)
    u64::try_from(total.div_ceil(1_000)).ok().filter(|ms| *ms <= 100 * 365 * 86_400_000)
}

#[cfg(test)]
mod tests {
    use super::millis;

    #[test]
    fn what_go_takes() {
        for (text, ms) in [("1h30m", 5_400_000), ("500ms", 500), ("1.5s", 1500), ("2d", 172_800_000), ("0", 0), ("10us", 1), ("1m30s", 90_000)] {
            assert_eq!(millis(text), Some(ms), "{text}");
        }
        for text in ["", "5", "-1s", "s", "1x", "1s2", "9999999999999999999999h", "1..5s"] {
            assert_eq!(millis(text), None, "{text}");
        }
    }
}
