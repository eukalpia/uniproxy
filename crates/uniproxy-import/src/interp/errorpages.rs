//! Error pages of a frontend: errorfile, errorloc, errorloc302 and errorloc303.
use super::{Ctx, Proxy};
use crate::lexer::Word;
use uniproxy_config::model::{ErrorAction, ErrorEntry, ERROR_CODES};

pub(super) fn errorfile(p: &mut Proxy, args: &[Word], line: usize, cx: &mut Ctx<'_>) {
    let [code, file] = args else {
        cx.diags.error(line, "errorfile: нужны код статуса и файл");
        return;
    };
    if let Some(code) = status_code(code, line, "errorfile", cx) {
        let action = ErrorAction::File(file.text.clone().into());
        set(p, code, action, line);
    }
}

/// The last page for a code is the one that counts, also over one of `defaults`.
fn set(p: &mut Proxy, code: u16, action: ErrorAction, line: usize) {
    p.errors.retain(|(e, _)| e.code != code);
    p.errors.push((ErrorEntry { code, action }, line));
}

/// `http-error status <code> [content-type <type>] [errorfile <file> | string <text>] [hdr <name> <value>]*`.
/// The body is a string written here, or a complete response file as `errorfile`. `file`,
/// `lf-file`, `lf-string`, `errorfiles` and `default-errorfiles` are not converted.
pub(super) fn http_error(p: &mut Proxy, args: &[Word], line: usize, cx: &mut Ctx<'_>) {
    let [kw, code, rest @ ..] = args else {
        cx.diags.error(line, "http-error: нужен status <код>");
        return;
    };
    if !kw.is("status") {
        cx.diags.error(line, "http-error: нужен status <код>");
        return;
    }
    let Some(code) = status_code(code, line, "http-error", cx) else {
        return;
    };
    let (mut content_type, mut body, mut headers, mut file) = (None, None, Vec::new(), None);
    let (mut payload_file, mut reset) = (None, false);
    let mut i = 0;
    while let Some(w) = rest.get(i) {
        let value = rest.get(i + 1);
        match (w.text.as_str(), value) {
            ("content-type", Some(v)) => content_type = Some(v.text.clone()),
            ("string", Some(v)) => body = Some(v.text.clone()),
            ("errorfile", Some(v)) => file = Some(v.text.clone()),
            ("file", Some(v)) => payload_file = Some(v.text.clone()),
            ("default-errorfiles", _) => {
                reset = true;
                i += 1;
                continue;
            }
            ("hdr", Some(n)) => {
                let Some(v) = rest.get(i + 2) else {
                    cx.diags.error(line, "http-error hdr: нужны имя и значение");
                    return;
                };
                let name = n.text.as_str();
                if !super::valid_header_name(name) {
                    cx.diags.error(line, format!("http-error hdr: имя \"{name}\" недопустимо"));
                    return;
                }
                // HAProxy drops these in an error reply and warns; the proxy writes them itself. (So it does
                // with `connection`.)
                if ["content-length", "transfer-encoding", "content-type", "connection"].iter().any(|h| name.eq_ignore_ascii_case(h)) {
                    cx.diags.warn(line, format!("http-error hdr {name}: заголовок игнорируется, как в HAProxy: ответ с ошибкой задаёт его UniProxy сам"));
                    i += 3;
                    continue;
                }
                if v.text.contains('%') {
                    cx.diags.error(line, "http-error hdr: значение в формате журнала не переносится: UniProxy пишет значение как есть");
                    return;
                }
                if v.text.chars().any(char::is_control) {
                    cx.diags.error(line, format!("http-error hdr {name}: значение содержит управляющие символы"));
                    return;
                }
                if has_header(&headers, name) {
                    cx.diags.error(line, format!("http-error hdr {name}: заголовок задан дважды, а у страницы UniProxy он один"));
                    return;
                }
                headers.push((name.to_string(), v.text.clone()));
                i += 3;
                continue;
            }
            (other, _) => {
                cx.diags.error(line, format!("http-error {other}: не переносится (есть status, content-type, string, file, errorfile, hdr, default-errorfiles)"));
                return;
            }
        }
        i += 2;
    }
    if reset {
        if file.is_some()
            || body.is_some()
            || payload_file.is_some()
            || content_type.is_some()
            || !headers.is_empty()
        {
            cx.diags.error(line, "http-error default-errorfiles не сочетается с string, file, errorfile, content-type и hdr");
            return;
        }
        if p.errorfiles.is_some() {
            cx.diags.warn(
                line,
                format!("http-error status {code} default-errorfiles не переопределяет именованную секцию errorfiles в UniProxy"),
            );
        }
        // HAProxy: the default message of the proxy for this status again.
        p.errors.retain(|(e, _)| e.code != code);
        return;
    }
    let action = match (file, body, payload_file) {
        (Some(path), None, None) if content_type.is_none() && headers.is_empty() => ErrorAction::File(path.into()),
        (Some(_), _, _) => {
            cx.diags.error(line, "http-error errorfile не сочетается с string, file, content-type и hdr");
            return;
        }
        (None, None, Some(path)) => {
            let Some(content_type) = content_type else {
                cx.diags.error(line, "http-error file: нужен content-type");
                return;
            };
            // Read only when a config directory is given, through the bounded regular-file reader,
            // so in-memory imports cannot read local files and special files cannot hang or fill memory.
            let Some(dir) = cx.base_dir else {
                cx.diags.error(line, format!("http-error file: \"{path}\" не читается: каталог конфига не задан"));
                return;
            };
            let full = dir.join(&path);
            match crate::read_file::text(&full) {
                Ok(body) => ErrorAction::Text { content_type, body, headers },
                Err(e) if e.kind() == std::io::ErrorKind::InvalidData => {
                    cx.diags.error(line, format!("http-error file: \"{path}\" не текст UTF-8: страница переносится только текстовая"));
                    return;
                }
                Err(e) => {
                    cx.diags.error(line, format!("http-error file: \"{path}\" не читается: {e}"));
                    return;
                }
            }
        }
        (None, Some(body), None) => {
            let Some(content_type) = content_type else {
                cx.diags.error(line, "http-error string: нужен content-type");
                return;
            };
            ErrorAction::Text { content_type, body, headers }
        }
        (None, Some(_), Some(_)) => {
            cx.diags.error(line, "http-error: string и file вместе не задаются");
            return;
        }
        (None, None, None) => {
            cx.diags.error(line, "http-error: нужен string, file или errorfile");
            return;
        }
    };
    set(p, code, action, line);
}

pub(super) fn errorloc(p: &mut Proxy, kw: &str, args: &[Word], line: usize, cx: &mut Ctx<'_>) {
    let [code, url] = args else {
        cx.diags.error(line, format!("{kw}: нужны код статуса и адрес"));
        return;
    };
    let Some(code) = status_code(code, line, kw, cx) else {
        return;
    };
    let redirect = if kw == "errorloc303" { 303 } else { 302 };
    if !url.text.starts_with("http://") && !url.text.starts_with("https://") && !url.text.starts_with('/') {
        cx.diags.error(line, format!("{kw}: адрес \"{}\" не переносится: нужен абсолютный путь или http(s)://", url.text));
        return;
    }
    let action = ErrorAction::Loc { url: url.text.clone(), code: redirect };
    set(p, code, action, line);
}

/// Whether a header is in the list, whose names are keys in the output.
pub(super) fn has_header(headers: &[(String, String)], name: &str) -> bool {
    headers.iter().any(|(n, _)| n.eq_ignore_ascii_case(name))
}

fn status_code(w: &Word, line: usize, kw: &str, cx: &mut Ctx<'_>) -> Option<u16> {
    match w.text.parse::<u16>() {
        Ok(c) if ERROR_CODES.contains(&c) => Some(c),
        _ => {
            cx.diags.error(line, format!("{kw}: код \"{}\" не поддерживается UniProxy", w.text));
            None
        }
    }
}
