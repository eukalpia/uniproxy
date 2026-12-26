//! The `bandwidth` block of the output, from the `bwlim` filters of all sections. A filter belongs
//! to its section, a limit to the whole configuration: the rules are given the names of the limits.

use std::ops::Range;
use std::time::Duration;

use uniproxy_config::model::{BandwidthDef, BandwidthWay};

use super::tcp::locate;
use crate::extras::SRC_FILE;
use crate::interp::{BandwidthFilter, Ctx, HttpAction, Proxy, Shared};
use crate::time::parse_ms;

/// A filter, and the limit that it has become. `None`: it is not enabled.
type Known = (String, Option<String>);

/// A limit, and the table it was in: two sections that have one key and one table share it.
type Made = (BandwidthDef, Option<String>);

/// The limits of all `proxies`, whose rules name them from here on.
pub(crate) fn limits(proxies: &mut [Proxy], cx: &mut Ctx<'_>) -> Vec<BandwidthDef> {
    let mut all: Vec<Made> = Vec::new();
    for i in 0..proxies.len() {
        let known: Vec<Known> = proxies[i]
            .bandwidth
            .iter()
            .filter_map(|f| match f.enabled {
                true => Some((f.name.clone(), Some(limit(f, i, proxies, &mut all, cx)?))),
                false => {
                    cx.diags.warn(f.line, format!("filter-config {} без enabled: он выключен, его правила не переносятся", f.name));
                    Some((f.name.clone(), None))
                }
            })
            .collect();
        if known.len() == proxies[i].bandwidth.len() {
            name_in_rules(&mut proxies[i], &known, cx);
        }
    }
    let all: Vec<BandwidthDef> = all.into_iter().map(|(def, _)| def).collect();
    // The rules are compiled with the limits, and so find those that they name.
    match uniproxy_core::pace::limits(&all, &cx.acls) {
        Ok(limits) => cx.acls = cx.acls.clone().with_bandwidth(limits),
        Err(e) => {
            let (line, why) = locate(&e);
            cx.diags.error(line, why);
        }
    }
    all
}

/// The name of the limit that `f` becomes: its own, unless another section has it.
fn limit(f: &BandwidthFilter, of: usize, proxies: &[Proxy], all: &mut Vec<Made>, cx: &mut Ctx<'_>) -> Option<String> {
    let own = proxies[of].name.as_deref().unwrap_or("frontend");
    let (period, per, table) = match &f.shared {
        Shared::Not { period } => (*period, None, None),
        Shared::By { key, table } => {
            let table = table.as_deref().unwrap_or(own);
            match period_of(table, f.way, proxies) {
                Ok(period) => (period, Some(key.clone()), Some(table.to_string())),
                Err(why) => {
                    cx.diags.error(f.line, format!("фильтр {}: {why}", f.name));
                    return None;
                }
            }
        }
    };
    let plain: String = f.name.chars().map(|c| if c.is_ascii_alphanumeric() || "_-.".contains(c) { c } else { '_' }).take(64).collect();
    let mut def = BandwidthDef {
        name: plain.clone(),
        way: f.way,
        bytes: f.bytes,
        period: Duration::from_millis(period),
        per,
        min_size: f.min_size,
        file: SRC_FILE.to_string(),
        line: f.line,
    };
    let names = std::iter::once(plain.clone()).chain((1..).map(|n| match n {
        1 => format!("{own}-{plain}"),
        _ => format!("{own}-{plain}-{n}"),
    }));
    for name in names {
        def.name = name;
        match all.iter().find(|(other, _)| other.name == def.name) {
            Some((other, at)) if *at == table && BandwidthDef { line: def.line, ..other.clone() } == def => break,
            Some(_) => {}
            None => {
                all.push((def.clone(), table.clone()));
                break;
            }
        }
    }
    Some(def.name)
}

/// The period over which `table` keeps the rate of the bytes that go this way.
fn period_of(table: &str, way: BandwidthWay, proxies: &[Proxy]) -> Result<u64, String> {
    let counter = match way {
        BandwidthWay::Upload => "bytes_in_rate(",
        BandwidthWay::Download => "bytes_out_rate(",
    };
    let declared = proxies.iter().filter(|p| p.name.as_deref() == Some(table)).flat_map(|p| &p.stick_tables);
    let mut declared = declared.peekable();
    if declared.peek().is_none() {
        return Err(format!("нет stick-table с именем \"{table}\""));
    }
    let period = declared.flat_map(|t| &t.store).find_map(|s| s.strip_prefix(counter)?.strip_suffix(')'));
    parse_ms(period.ok_or_else(|| format!("в stick-table \"{table}\" нет {counter}ПЕРИОД)"))?)
}

/// Puts the names of the limits into the rules. Those that name no enabled filter are dropped.
fn name_in_rules(p: &mut Proxy, known: &[Known], cx: &mut Ctx<'_>) {
    let mut named = |text: &mut String, line: usize| -> bool {
        let Some(at) = name_at(text) else { return true };
        match known.iter().find(|(name, _)| *name == text[at.clone()]) {
            Some((_, Some(limit))) => text.replace_range(at, limit),
            Some((_, None)) => return false,
            None => cx.diags.error(line, format!("set-bandwidth-limit {}: в этой секции нет такого фильтра", &text[at])),
        }
        true
    };
    p.http_rules.retain_mut(|r| match &mut r.action {
        HttpAction::Verbatim { text, .. } => named(text, r.line),
        _ => true,
    });
    p.tcp_rules.retain_mut(|r| named(&mut r.text, r.line));
    p.tcp_response.retain_mut(|r| named(&mut r.text, r.line));
}

/// Where the text of a rule has the name of the limit, if it is a `set-bandwidth-limit`.
fn name_at(text: &str) -> Option<Range<usize>> {
    let rule = text.trim_start();
    let rule = rule.strip_prefix("content").map_or(rule, str::trim_start);
    let name = rule.strip_prefix("set-bandwidth-limit")?.trim_start();
    let start = text.len() - name.len();
    let len = name.find(char::is_whitespace).unwrap_or(name.len());
    (len > 0).then_some(start..start + len)
}
