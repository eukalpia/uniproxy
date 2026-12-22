//! Лимит частоты: `deny` по счётчику `track-sc0` переводится в лимит сайта.

use crate::cond;
use crate::interp::{CondSrc, Ctx, HttpRule, Proxy, StickTable, Track, TrackKey};
use crate::time::format_ms;
use super::rules::is_rate;
use uniproxy_config::model::{Period, RateKey, RateLimit};

/// Лимит частоты из `track-sc0` и `http-request deny if { sc_http_req_rate(0) gt N }`.
pub(super) fn rate_of(p: &Proxy, cx: &mut Ctx<'_>) -> Option<Option<RateLimit>> {
    let denies: Vec<&HttpRule> = p
        .http_rules
        .iter()
        .filter(|r| is_rate(r, &p.acls))
        .collect();
    let Some(deny) = denies.first() else {
        if p.track_sc0.is_some() {
            let line = p.track_sc0.as_ref().map(|t| t.line).unwrap_or(p.line);
            cx.diags.warn(
                line,
                "track-sc0 без правила deny: счётчик ни на что не влияет, не переносится",
            );
        }
        return Some(None);
    };
    if denies.len() > 1 {
        cx.diags.error(denies[1].line, "несколько правил лимита на фронтенде не переносятся: UniProxy задаёт один лимит на сайт");
        return None;
    }
    let CondSrc::Words(words, line) = &deny.cond else {
        cx.diags.error(deny.line, "deny без условия не переносится");
        return None;
    };
    let (threshold, ge) = match cond::deny_threshold(words, &p.acls) {
        Ok(v) => v,
        Err(msg) => {
            cx.diags.error(*line, msg);
            return None;
        }
    };
    let Some(track) = &p.track_sc0 else {
        cx.diags
            .error(*line, "deny по счётчику без track-sc0 не переносится");
        return None;
    };
    if track.table.is_some() {
        cx.diags.error(
            track.line,
            "именованные stick-таблицы (table) не поддерживаются",
        );
        return None;
    }
    let [table] = p.stick_tables.as_slice() else {
        cx.diags.error(
            track.line,
            "для track-sc0 нужна ровно одна stick-table в секции",
        );
        return None;
    };

    let key = rate_key(track, table, cx)?;
    let window_ms = rate_window(table, cx)?;

    // Порог `gt N` разрешает N запросов за период, `ge N` — N-1.
    let allowed = if ge {
        threshold.checked_sub(1)
    } else {
        Some(threshold)
    };
    let Some(allowed) = allowed.filter(|a| *a > 0) else {
        cx.diags
            .error(*line, "лимит 0 запросов (полный запрет) не переносится");
        return None;
    };
    Some(Some(rate_limit(allowed, window_ms, key, *line, cx)?))
}

fn rate_key(track: &Track, table: &StickTable, cx: &mut Ctx<'_>) -> Option<RateKey> {
    match &track.key {

        TrackKey::Src => {
            if !matches!(table.ttype.as_str(), "ip" | "ipv6") {
                cx.diags.error(
                    table.line,
                    format!(
                        "track-sc0 src требует stick-table type ip, а не {}",
                        table.ttype
                    ),
                );
                return None;
            }
            Some(RateKey::Ip)
        }
        TrackKey::Header(name) => {
            if table.ttype != "string" {
                cx.diags.error(
                    table.line,
                    format!("track-sc0 hdr({name}) требует stick-table type string"),
                );
                return None;
            }
            Some(RateKey::Header(name.clone()))
        }

    }
}

fn rate_window(table: &StickTable, cx: &mut Ctx<'_>) -> Option<u64> {

    let Some(window) = table.store.iter().find_map(|s| {
        s.strip_prefix("http_req_rate(")
            .and_then(|r| r.strip_suffix(')'))
    }) else {
        cx.diags.error(
            table.line,
            "stick-table должна хранить http_req_rate(период)",
        );
        return None;
    };
    let window_ms = match crate::time::parse_ms(window) {
        Ok(ms) => ms,
        Err(e) => {
            cx.diags.error(table.line, format!("http_req_rate: {e}"));
            return None;
        }
    };

    Some(window_ms)
}

/// Пересчёт «A запросов за W мс» в `N/s|m|h`. Точное значение, если оно существует;
/// иначе округление вниз до запросов в минуту с предупреждением.
/// Арифметика в `u128`: порог из конфига может быть любым `u64`.
fn rate_limit(
    allowed: u64,
    window_ms: u64,
    key: RateKey,
    line: usize,
    cx: &mut Ctx<'_>,
) -> Option<RateLimit> {
    let allowed = u128::from(allowed);
    let window = u128::from(window_ms);
    let max = u128::from(u32::MAX);
    let units = [
        (Period::Second, 1_000u128),
        (Period::Minute, 60_000),
        (Period::Hour, 3_600_000),
    ];
    for (period, unit_ms) in units {
        let num = allowed * unit_ms;
        if num.is_multiple_of(window) {
            let count = num / window;
            if (1..=max).contains(&count) {
                return Some(RateLimit {
                    count: count as u32,
                    period,
                    key,
                });
            }
        }
    }
    let per_minute = allowed * 60_000 / window;
    if (1..=max).contains(&per_minute) {
        cx.diags.warn(
            line,
            format!(
                "лимит {allowed} запросов за {} переносится округлённо вниз до {per_minute}/m: точного эквивалента нет",
                format_ms(window_ms)
            ),
        );
        return Some(RateLimit {
            count: per_minute as u32,
            period: Period::Minute,
            key,
        });
    }
    let per_hour = allowed * 3_600_000 / window;
    if (1..=max).contains(&per_hour) {
        cx.diags.warn(
            line,
            format!("лимит переносится округлённо вниз до {per_hour}/h: точного эквивалента нет"),
        );
        return Some(RateLimit {
            count: per_hour as u32,
            period: Period::Hour,
            key,
        });
    }
    cx.diags.error(
        line,
        "лимит вне диапазона UniProxy (от 1 запроса в час до 4294967295 в секунду)",
    );
    None
}
