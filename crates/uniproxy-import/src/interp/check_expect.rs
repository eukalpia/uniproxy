//! `http-check expect` and `tcp-check expect`: what the reply is matched against, and the options
//! of the rule (`min-recv`, `comment`, `ok-status`, `error-status`, `tout-status` and those that
//! only the log shows). HAProxy takes them in any order, and so does this.

use super::Ctx;
use super::check_more::unhex;
use crate::lexer::Word;
use uniproxy_config::model::{ExpectOpts, HttpRule, HttpTest, Pattern, PatternHow, TcpExpect, TcpStep};

/// An `expect` rule whose match is a `T`.
struct Rule<T> {
    negate: bool,
    test: T,
    comment: Option<String>,
    opts: ExpectOpts,
}

/// `http-check expect ...`; `comment` is that of the `http-check comment` before it.
pub(super) fn http(args: &[Word], comment: Option<&String>, line: usize, cx: &mut Ctx<'_>) -> Option<HttpRule> {
    let rule = report("http-check expect", parse(args, http_match), line, cx)?;
    Some(HttpRule { negate: rule.negate, test: rule.test, comment: rule.comment.or_else(|| comment.cloned()), opts: rule.opts })
}

/// `tcp-check expect ...`.
pub(super) fn tcp(args: &[Word], comment: Option<&String>, line: usize, cx: &mut Ctx<'_>) -> Option<TcpStep> {
    let rule = report("tcp-check expect", parse(args, tcp_match), line, cx)?;
    let test = if rule.negate { TcpExpect::Not(Box::new(rule.test)) } else { rule.test };
    Some(TcpStep::Expect(test, rule.comment.or_else(|| comment.cloned()), rule.opts))
}

/// Tells what is wrong with a rule, and what of it is lost.
fn report<T>(what: &str, parsed: Result<(Rule<T>, Vec<&str>), String>, line: usize, cx: &mut Ctx<'_>) -> Option<Rule<T>> {
    match parsed {
        Ok((rule, lost)) => {
            for name in lost {
                cx.diags.warn(line, format!("{what} {name}: это только текст в журнале HAProxy, UniProxy пишет свой: не переносится"));
            }
            Some(rule)
        }
        Err(e) => {
            cx.diags.error(line, format!("{what}{}{e}", if e.starts_with(':') { "" } else { " " }));
            None
        }
    }
}

/// Reads a match that starts at the first of the words: the test and how many words it takes.
type Match<T> = fn(&[Word]) -> Result<(T, usize), String>;

/// The rule, and the options in it that do not carry over.
fn parse<T>(args: &[Word], read: Match<T>) -> Result<(Rule<T>, Vec<&str>), String> {
    let (mut opts, mut comment, mut test, mut negate) = (ExpectOpts::default(), None, None, false);
    let mut lost = Vec::new();
    let mut words = args.to_vec();
    let mut at = 0;
    while let Some(word) = words.get(at) {
        let kw = word.text.as_str();
        // `!` stands by itself or in front of the word it turns around.
        let bare = kw.trim_start_matches('!');
        if bare.len() < kw.len() {
            negate ^= (kw.len() - bare.len()) % 2 == 1;
            if bare.is_empty() {
                at += 1;
            } else {
                words[at].text = bare.to_string();
            }
            continue;
        }
        let is_option = matches!(
            kw,
            "min-recv" | "comment" | "ok-status" | "error-status" | "tout-status" | "on-success" | "on-error" | "status-code"
        );
        if !is_option {
            let (found, taken) = read(&words[at..])?;
            if test.replace(found).is_some() {
                return Err(": нужен только один образец".into());
            }
            at += taken;
            continue;
        }
        let Some(value) = words.get(at + 1).map(|w| w.text.as_str()) else {
            return Err(format!("{kw}: нужно значение"));
        };
        let status = value.to_ascii_uppercase();
        match (kw, status.as_str()) {
            ("min-recv", "-1") => opts.min_recv = None,
            ("min-recv", _) => {
                let n = value.parse::<u32>().ok().filter(|n| *n <= 16 * 1024);
                opts.min_recv = Some(n.ok_or_else(|| format!("min-recv {value}: нужно число от -1 до 16384 (дальше ответ не читается)"))?);
            }
            ("comment", _) => comment = Some(value.to_string()),
            ("ok-status", "L7OKC") => opts.drain_on_match = true,
            ("ok-status", "L7OK" | "L6OK" | "L4OK") => opts.drain_on_match = false,
            ("error-status", "L7OKC") => opts.drain_on_mismatch = true,
            // These name the failure in the log of HAProxy; all of them are one.
            ("error-status", "L7RSP" | "L7STS" | "L6RSP" | "L4CON") => opts.drain_on_mismatch = false,
            ("tout-status", "L7TOUT" | "L6TOUT" | "L4TOUT") => {}
            ("ok-status" | "error-status" | "tout-status", _) => return Err(format!("{kw}: статуса {value} здесь нет")),
            _ => lost.push(at),
        }
        at += 2;
    }
    let test = test.ok_or(": нужен образец")?;
    Ok((Rule { negate, test, comment, opts }, lost.into_iter().map(|i| args[i].text.as_str()).collect()))
}

/// The word after the first one: what `kw` is to be compared with.
fn operand(words: &[Word]) -> Result<&str, String> {
    words.get(1).map(|w| w.text.as_str()).ok_or_else(|| format!("{}: нужен образец", words[0].text))
}

fn http_match(words: &[Word]) -> Result<(HttpTest, usize), String> {
    let kw = words[0].text.as_str();
    let test = match kw {
        "status" => HttpTest::Status(status_ranges(operand(words)?)?),
        "rstatus" => HttpTest::RStatus(operand(words)?.to_string()),
        "string" => HttpTest::String(operand(words)?.as_bytes().to_vec()),
        "rstring" => HttpTest::RString(operand(words)?.to_string()),
        "hdr" | "fhdr" => return header(words),
        _ => return Err(format!("{kw}: не переносится")),
    };
    Ok((test, 2))
}

/// `hdr name [-m <how>] <name> [value [-m <how>] <value>]`; `fhdr` takes the value as a whole.
fn header(words: &[Word]) -> Result<(HttpTest, usize), String> {
    let kw = words[0].text.as_str();
    if words.get(1).is_none_or(|w| w.text != "name") {
        return Err(format!("{kw}: после него переносится только name"));
    }
    let (name, mut taken) = pattern(kw, &words[2..])?;
    taken += 2;
    let value = match words.get(taken).map(|w| w.text.as_str()) {
        Some("value") => {
            let (value, more) = pattern(kw, &words[taken + 1..])?;
            taken += 1 + more;
            Some(value)
        }
        Some("value-lf") => return Err(format!("{kw}: value-lf не переносится")),
        _ => None,
    };
    Ok((HttpTest::Header { name, value, whole: kw == "fhdr" }, taken))
}

/// `[-m <how>] <text>` and how many words it takes.
fn pattern(kw: &str, words: &[Word]) -> Result<(Pattern, usize), String> {
    let missing = || format!("{kw}: нужен образец");
    if words.first().is_none_or(|w| w.text != "-m") {
        return Ok((Pattern::is(words.first().ok_or_else(missing)?.text.as_str()), 1));
    }
    let how = match words.get(1).map_or("", |w| w.text.as_str()) {
        "str" => PatternHow::Is,
        "beg" => PatternHow::Begins,
        "end" => PatternHow::Ends,
        "sub" => PatternHow::Contains,
        "reg" => PatternHow::Regex,
        other => return Err(format!("{kw} -m {other}: есть str, beg, end, sub и reg")),
    };
    Ok((Pattern { how, text: words.get(2).ok_or_else(missing)?.text.clone() }, 3))
}

fn tcp_match(words: &[Word]) -> Result<(TcpExpect, usize), String> {
    let kw = words[0].text.as_str();
    let test = match kw {
        "string" => TcpExpect::String(operand(words)?.as_bytes().to_vec()),
        "rstring" => TcpExpect::RString(operand(words)?.to_string()),
        "binary" => TcpExpect::Binary(unhex(operand(words)?).ok_or("binary: ожидалась hex-строка")?),
        "rbinary" => TcpExpect::RBinary(operand(words)?.to_string()),
        "string-lf" => TcpExpect::StringLf(operand(words)?.to_string()),
        "binary-lf" => TcpExpect::BinaryLf(operand(words)?.to_string()),
        _ => return Err(format!("{kw}: не переносится")),
    };
    Ok((test, 2))
}

fn status_ranges(text: &str) -> Result<Vec<(u16, u16)>, String> {
    let range = |part: &str| {
        let (lo, hi) = part.split_once('-').unwrap_or((part, part));
        let (lo, hi) = (lo.parse::<u16>().ok()?, hi.parse::<u16>().ok()?);
        ((100..=599).contains(&lo) && lo <= hi && hi <= 599).then_some((lo, hi))
    };
    text.split(',').map(|part| range(part).ok_or_else(|| format!("status: код \"{part}\" не разобран"))).collect()
}
