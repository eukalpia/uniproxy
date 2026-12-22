//! Проверки здоровья: `option httpchk`, `http-check`, `tcp-check`.

use super::{Ctx, Proxy};
use crate::lexer::Word;
use uniproxy_config::model::CheckKind;

/// Проверка здоровья: HTTP (`option httpchk`) или TCP (`option tcp-check` / голый `check`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Check {
    Http {
        method: Option<String>,
        uri: Option<String>,
        line: usize,
    },
    Tcp {
        line: usize,
    },
    /// `option mysql-check`, `pgsql-check`, `ldap-check`, `ssl-hello-chk`: a wire check.
    Wire {
        kind: CheckKind,
        line: usize,
    },
}

/// `option httpchk [МЕТОД] [URI] [ВЕРСИЯ] [ХОСТ]`. Возвращает метод, uri и флаг «версия проигнорирована».
pub(super) fn httpchk_args(rest: &[Word]) -> Result<(Option<String>, Option<String>, bool), String> {
    match rest {
        [] => Ok((None, None, false)),
        [one] if one.text.starts_with('/') => Ok((None, Some(one.text.clone()), false)),
        [method] => Ok((Some(method.text.clone()), None, false)),
        [method, uri] if uri.text.starts_with('/') => {
            Ok((Some(method.text.clone()), Some(uri.text.clone()), false))
        }
        [method, uri, version]
            if uri.text.starts_with('/') && version.text.starts_with("HTTP/") =>
        {
            Ok((Some(method.text.clone()), Some(uri.text.clone()), true))
        }
        _ => Err("option httpchk: заголовок Host в проверке не переносится".into()),
    }
}

pub(super) fn http_check(p: &mut Proxy, args: &[Word], line: usize, cx: &mut Ctx<'_>) {
    let Some(kw) = args.first().map(|w| w.text.as_str()) else {
        cx.diags.error(line, "http-check: нужна подкоманда");
        return;
    };
    match kw {
        "send" => {
            let mut method = None;
            let mut uri = None;
            let mut i = 1;
            while i < args.len() {
                match args[i].text.as_str() {
                    "meth" => {
                        method = args.get(i + 1).map(|w| w.text.clone());
                        i += 2;
                    }
                    "uri" => {
                        uri = args.get(i + 1).map(|w| w.text.clone());
                        i += 2;
                    }
                    "ver" => i += 2,
                    other => {
                        cx.diags.error(
                            line,
                            format!("http-check send: параметр \"{other}\" не переносится"),
                        );
                        return;
                    }
                }
            }
            let (prev_method, prev_uri) = match &p.check {
                Some(Check::Http { method, uri, .. }) => (method.clone(), uri.clone()),
                _ => (None, None),
            };
            p.check = Some(Check::Http {
                method: method.or(prev_method),
                uri: uri.or(prev_uri),
                line,
            });
        }
        "expect" => match args.get(1).map(|w| w.text.as_str()) {
            Some("status") => cx.diags.warn(
                line,
                "http-check expect status: критерий успеха проверки в UniProxy свой, проверьте",
            ),
            _ => cx.diags.error(
                line,
                "http-check expect: критерий успеха (string, rstatus, header) не переносится",
            ),
        },
        "connect" => {
            if args.len() > 1 {
                cx.diags.error(
                    line,
                    "http-check connect с параметрами (ssl, port, addr) не переносится",
                );
            }
        }
        "comment" => cx.diags.warn(line, "http-check comment не переносится"),
        other => cx
            .diags
            .error(line, format!("http-check {other}: не переносится")),
    }
}

pub(super) fn tcp_check(p: &mut Proxy, args: &[Word], line: usize, cx: &mut Ctx<'_>) {
    match args.first().map(|w| w.text.as_str()) {
        Some("connect") if args.len() == 1 => p.check = Some(Check::Tcp { line }),
        Some("connect") => cx.diags.error(
            line,
            "tcp-check connect с параметрами (ssl, port) не переносится",
        ),
        Some(other) => cx.diags.error(
            line,
            format!("tcp-check {other}: скрипты проверки не переносятся"),
        ),
        None => cx.diags.error(line, "tcp-check: нужна подкоманда"),
    }
}
