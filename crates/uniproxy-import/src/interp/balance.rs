//! Директива `balance`: алгоритм выбора сервера и его разбор.

use super::{wrong_section, Ctx, Proxy};
use crate::lexer::Word;
use crate::sections::{Directive, Kind};
use uniproxy_config::model::Balance;

pub(super) fn balance_directive(p: &mut Proxy, d: &Directive, cx: &mut Ctx<'_>, inherited: bool) {
    let args = &d.words[1..];
    let line = d.line;
    if !wrong_section(
        p,
        d,
        cx,
        inherited,
        &[Kind::Defaults, Kind::Backend, Kind::Listen],
    ) && let Some(b) = parse_balance(args, line, cx)
    {
        p.balance = Some((b, line));
    }
}

fn parse_balance(args: &[Word], line: usize, cx: &mut Ctx<'_>) -> Option<Balance> {
    let Some(algo) = args.first() else {
        cx.diags.error(line, "balance: нужен алгоритм");
        return None;
    };
    let extra = args.len() > 1;
    let text = algo.text.as_str();
    let plain = match text {
        "roundrobin" => Some(Balance::RoundRobin),
        "leastconn" => Some(Balance::LeastConn),
        "first" => Some(Balance::First),
        "source" => Some(Balance::Source),
        "random" => Some(Balance::Random),
        "uri" => Some(Balance::Uri(Default::default())),
        _ => None,
    };
    if let Some(b) = plain {
        if extra {
            cx.diags.error(
                line,
                format!("balance {text}: аргументы алгоритма не переносятся"),
            );
            return None;
        }
        return Some(b);
    }
    match text {
        _ if text.starts_with("hdr(") => {
            let name = text.strip_prefix("hdr(").and_then(|r| r.strip_suffix(')'));
            match name {
                Some(name) if !extra => Some(Balance::Header(name.to_ascii_lowercase())),
                _ => {
                    cx.diags.error(line, format!("balance {text}: аргументы алгоритма не переносятся или имя задано неверно"));
                    None
                }
            }
        }
        _ => {
            cx.diags.error(
                line,
                format!("balance {text}: алгоритм не переносится; поддерживаются roundrobin, leastconn, first, source, random, uri, hdr(имя)"),
            );
            None
        }
    }
}
