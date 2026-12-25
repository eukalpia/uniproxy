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
    let text = algo.text.as_str();
    let rest: Vec<&str> = args[1..].iter().map(|w| w.text.as_str()).collect();
    // The same words in our own spelling; the configuration's parser then judges them.
    let ours = match (text, rest.as_slice()) {
        ("roundrobin", []) => "round-robin".to_string(),
        ("leastconn", []) => "least-conn".to_string(),
        ("first" | "source" | "random", []) => text.to_string(),
        ("uri", _) => args.iter().map(|w| w.text.as_str()).collect::<Vec<_>>().join(" "),
        ("url_param", [name]) => format!("url_param:{name}"),
        (_, []) if text.starts_with("random(") && text.ends_with(')') => match &text["random(".len()..text.len() - 1] {
            // One draw is plain random.
            "1" => "random".to_string(),
            n => format!("random draws {n}"),
        },
        (_, [] | ["use_domain_only"]) if text.starts_with("hdr(") => args.iter().map(|w| w.text.as_str()).collect::<Vec<_>>().join(" "),
        _ => {
            cx.diags.error(
                line,
                format!("balance {text}: не переносится; поддерживаются roundrobin, leastconn, first, source, random, random(N), uri [len N] [depth N] [whole] [path-only], url_param ИМЯ (без check_post), hdr(ИМЯ) [use_domain_only]"),
            );
            return None;
        }
    };
    match uniproxy_config::value::parse_balance(&ours) {
        Ok(b) => Some(b),
        Err(e) => {
            cx.diags.error(line, format!("balance {text}: {}", e.message));
            None
        }
    }
}
