//! `filter bwlim-in|bwlim-out` and `filter-config bwlim-in|bwlim-out`: the bandwidth limits that
//! the `set-bandwidth-limit` rules of the section name.

use uniproxy_config::model::{BandwidthDef, BandwidthWay};

use super::{Ctx, Proxy};
use crate::lexer::Word;
use crate::time::parse_ms;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BandwidthFilter {
    pub name: String,
    pub way: BandwidthWay,
    pub bytes: u64,
    pub shared: Shared,
    pub min_size: u32,
    /// `filter-config` without `enabled`: its rules do nothing.
    pub enabled: bool,
    pub line: usize,
}

/// Who is under one limit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Shared {
    /// Each stream has it for itself, over so many milliseconds.
    Not { period: u64 },
    /// The streams with one key; the table (the section's own if not named) tells the period.
    By { key: String, table: Option<String> },
}

/// `filter KIND NAME ...`, or `filter-config KIND id NAME [enabled] ...`.
pub(super) fn filter(p: &mut Proxy, args: &[Word], line: usize, is_config: bool, cx: &mut Ctx<'_>) {
    let kw = if is_config { "filter-config" } else { "filter" };
    let kind = args.first().map_or("", |w| w.text.as_str());
    let way = match kind {
        "bwlim-in" => BandwidthWay::Upload,
        "bwlim-out" => BandwidthWay::Download,
        "spoe" => return super::spoe::filter(p, &args[1..], line, is_config, cx),
        // These only say where a filter stands among the others: `compression`, `decompression`,
        // the cache rules and `use-fcgi-app` do the work with or without the line.
        "compression" | "comp-req" | "comp-res" | "decomp-req" | "decomp-res" if !is_config && args.len() == 1 => return,
        "http-comp-req" | "http-comp-res" | "decomp-req" | "decomp-res" if is_config && (args.len() == 1 || (args.len() == 2 && args[1].is("enabled"))) => return,
        "cache" | "fcgi-app" if !is_config && args.len() == 2 => return,
        "cache-store" | "fcgi" if is_config && args.len() >= 3 && args[1].is("id") => {
            if kind == "fcgi" && args.len() == 3 {
                cx.diags.error(line, format!("filter-config fcgi {}: без enabled не переносится: приложение не узнало бы своих параметров", args[2].text));
            }
            return;
        }
        _ => return cx.diags.error(line, format!("{kw} {kind}: из фильтров переносятся только bwlim-in, bwlim-out и spoe")),
    };
    let (name, enabled, options) = match &args[1..] {
        [id, name, on, rest @ ..] if is_config && id.is("id") && on.is("enabled") => (name, true, rest),
        [id, name, rest @ ..] if is_config && id.is("id") => (name, false, rest),
        [name, rest @ ..] if !is_config => (name, true, rest),
        _ => return cx.diags.error(line, format!("{kw} {kind}: нужно имя")),
    };
    if p.bandwidth.iter().any(|f| f.name == name.text) {
        return cx.diags.error(line, format!("{kw} {kind}: имя \"{}\" уже есть в этой секции", name.text));
    }
    match limit(options) {
        Ok((bytes, shared, min_size)) => {
            p.bandwidth.push(BandwidthFilter { name: name.text.clone(), way, bytes, shared, min_size, enabled, line });
        }
        Err(why) => cx.diags.error(line, format!("{kw} {kind} {}: {why}", name.text)),
    }
}

fn limit(options: &[Word]) -> Result<(u64, Shared, u32), String> {
    let (mut each, mut period, mut all, mut key, mut table) = (None, None, None, None, None);
    let mut min_size = BandwidthDef::DEFAULT_MIN_SIZE;
    for option in options.chunks(2) {
        let [name, value] = option else { return Err(format!("{} требует значение", option[0].text)) };
        let text = value.text.as_str();
        match name.text.as_str() {
            "default-limit" => each = Some(size(text)?),
            "default-period" => period = Some(parse_ms(text)?),
            "limit" => all = Some(size(text)?),
            "key" => key = Some(text.to_string()),
            "table" => table = Some(text.to_string()),
            "min-size" => {
                let n = size(text)?;
                min_size = u32::try_from(n).ok().filter(|n| (1..=64 << 10).contains(n)).ok_or("min-size: от 1 до 64k")?;
            }
            other => return Err(format!("неизвестный параметр \"{other}\"")),
        }
    }
    match (each, period, all, key, table) {
        (Some(bytes), Some(period), None, None, None) => Ok((bytes, Shared::Not { period }, min_size)),
        (None, None, Some(bytes), Some(key), table) => Ok((bytes, Shared::By { key, table }, min_size)),
        _ => Err("нужны либо default-limit и default-period, либо limit и key".into()),
    }
}

/// A size of HAProxy, which is in bytes unless it says otherwise.
fn size(text: &str) -> Result<u64, String> {
    let (digits, shift) = match text.as_bytes().last() {
        Some(b'k' | b'K') => (&text[..text.len() - 1], 10),
        Some(b'm' | b'M') => (&text[..text.len() - 1], 20),
        Some(b'g' | b'G') => (&text[..text.len() - 1], 30),
        _ => (text, 0),
    };
    let n = digits.parse::<u64>().ok().and_then(|n| n.checked_mul(1 << shift));
    n.filter(|&n| n > 0).ok_or_else(|| format!("неверный размер \"{text}\""))
}
